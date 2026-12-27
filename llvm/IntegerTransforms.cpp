#include "NativeTransforms.h"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/InstIterator.h"

#include <algorithm>
#include <optional>

namespace nativeobfuscator {

uint64_t nextRandom(uint64_t &State) {
  State += UINT64_C(0x9e3779b97f4a7c15);
  uint64_t Mixed = State;
  Mixed = (Mixed ^ (Mixed >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  Mixed = (Mixed ^ (Mixed >> 27)) * UINT64_C(0x94d049bb133111eb);
  return Mixed ^ (Mixed >> 31);
}

uint64_t functionState(const llvm::Function &Function, uint64_t Seed) {
  uint64_t State = UINT64_C(0xcbf29ce484222325);
  for (unsigned char C : Function.getName()) {
    State ^= C;
    State *= UINT64_C(0x100000001b3);
  }
  return State ^ Seed;
}

static llvm::APInt modularInverse(const llvm::APInt &Factor) {
  unsigned Width = Factor.getBitWidth();
  llvm::APInt Inverse(Width, 1);
  llvm::APInt Two(Width, 2);
  // An odd factor is its own inverse modulo two. Each Newton step
  // doubles the number of correct low bits.
  for (unsigned Bits = 1; Bits < Width; Bits *= 2)
    Inverse *= Two - Factor * Inverse;
  return Inverse;
}

static bool isArithmetic(unsigned Opcode) {
  return Opcode == llvm::Instruction::Add || Opcode == llvm::Instruction::Sub ||
         Opcode == llvm::Instruction::Mul;
}

static bool isBitwise(unsigned Opcode) {
  return Opcode == llvm::Instruction::And || Opcode == llvm::Instruction::Or ||
         Opcode == llvm::Instruction::Xor;
}

bool hasSupportedWidth(llvm::Type *ValueType) {
  auto *Type = llvm::dyn_cast<llvm::IntegerType>(ValueType);
  if (!Type)
    return false;
  unsigned Width = Type->getBitWidth();
  return Width >= 4 && Width <= 64;
}

llvm::APInt encodingFactor(unsigned Width, uint64_t &State) {
  llvm::APInt Factor =
      llvm::APInt(64, nextRandom(State) | UINT64_C(1)).zextOrTrunc(Width);
  if (Factor.isOne() || Factor.isAllOnes())
    Factor = llvm::APInt(Width, 3);
  return Factor;
}

llvm::Value *buildEncoding(llvm::IRBuilder<> &Builder,
                           const llvm::BinaryOperator &Operation,
                           const llvm::APInt &Factor) {
  auto *Type = Operation.getType();
  auto *Scale = llvm::ConstantInt::get(Type, Factor);
  auto *Inverse = llvm::ConstantInt::get(Type, modularInverse(Factor));
  // Work in Z/(2^N), where an odd scale has a modular inverse. For add/sub,
  // scale both inputs; for mul, scale one input. Each original operand is
  // used once and the final inverse restores the original result.
  auto *Left =
      Builder.CreateMul(Operation.getOperand(0), Scale, "native.encode.left");
  llvm::Value *Encoded;
  if (Operation.getOpcode() == llvm::Instruction::Mul) {
    Encoded = Builder.CreateMul(Left, Operation.getOperand(1),
                                "native.encode.combined");
  } else {
    auto *Right = Builder.CreateMul(Operation.getOperand(1), Scale,
                                    "native.encode.right");
    Encoded = Builder.CreateBinOp(Operation.getOpcode(), Left, Right,
                                  "native.encode.combined");
  }
  return Builder.CreateMul(Encoded, Inverse, "native.encode.result");
}

llvm::Value *buildOffsetProduct(llvm::IRBuilder<> &Builder, llvm::Value *Left,
                                llvm::Value *Right, const llvm::APInt &Amount,
                                llvm::StringRef Prefix) {
  auto *Offset = llvm::ConstantInt::get(Left->getType(), Amount);
  // (Left + Offset) * Right - Offset * Right == Left * Right modulo 2^N.
  auto *Shifted = Builder.CreateAdd(Left, Offset, Prefix + ".shifted");
  auto *Product = Builder.CreateMul(Shifted, Right, Prefix + ".product");
  auto *Adjustment = Builder.CreateMul(Offset, Right, Prefix + ".adjustment");
  return Builder.CreateSub(Product, Adjustment);
}

static llvm::Value *buildSplitProduct(llvm::IRBuilder<> &Builder, llvm::Value *Left,
                               llvm::Value *Right, const llvm::APInt &Mask) {
  auto *Selected = llvm::ConstantInt::get(Right->getType(), Mask);
  auto *Complement = llvm::ConstantInt::get(Right->getType(), ~Mask);
  // The selected contribution is even. Toggling Left's high bit changes
  // the first product by a multiple of 2^N.
  auto *Sign = llvm::ConstantInt::get(Left->getType(),
                                      llvm::APInt::getSignMask(Mask.getBitWidth()));
  auto *Shifted = Builder.CreateXor(Left, Sign, "native.mix.shifted");
  auto *FirstBits = Builder.CreateAnd(Right, Selected, "native.mix.selected");
  auto *OtherBits = Builder.CreateAnd(Right, Complement, "native.mix.complement");
  auto *First = Builder.CreateMul(Shifted, FirstBits, "native.mix.first");
  auto *Other = Builder.CreateMul(Left, OtherBits, "native.mix.other");
  return Builder.CreateAdd(First, Other);
}

static llvm::Constant *integerLiteral(llvm::Value *Value) {
  auto *Constant = llvm::dyn_cast<llvm::Constant>(Value);
  if (!Constant)
    return nullptr;
  if (llvm::isa<llvm::ConstantInt>(Constant))
    return Constant;
  auto *Vector = llvm::dyn_cast<llvm::FixedVectorType>(Value->getType());
  if (!Vector)
    return nullptr;
  for (unsigned Lane = 0; Lane < Vector->getNumElements(); ++Lane)
    if (!llvm::isa_and_nonnull<llvm::ConstantInt>(Constant->getAggregateElement(Lane)))
      return nullptr;
  return Constant;
}

static llvm::Constant *literalMultiplier(llvm::Value *Value) {
  auto *Literal = integerLiteral(Value);
  return Literal && !Literal->isNullValue() ? Literal : nullptr;
}

static llvm::Constant *productInputMask(llvm::ConstantInt *Multiplier,
                                         uint64_t &State) {
  auto *Type = Multiplier->getType();
  unsigned Width = Multiplier->getBitWidth();
  if (Multiplier->isZero())
    return llvm::ConstantInt::get(Type, 0);
  unsigned Pivot = Width - 1 - Multiplier->getValue().countr_zero();
  unsigned End = Pivot + 1 + nextRandom(State) % (Width - Pivot);
  return llvm::ConstantInt::get(Type, llvm::APInt::getBitsSet(Width, Pivot, End));
}

static llvm::Constant *productCorrection(llvm::ConstantInt *Multiplier) {
  auto *Type = Multiplier->getType();
  if (Multiplier->isZero())
    return llvm::ConstantInt::get(Type, 0);
  return llvm::ConstantInt::get(Type, llvm::APInt::getSignMask(Multiplier->getBitWidth()));
}

static llvm::Value *buildConstantProduct(llvm::IRBuilder<> &Builder,
                                          llvm::Value *Input,
                                          llvm::Constant *Multiplier,
                                          uint64_t &State) {
  llvm::Constant *InputMask;
  llvm::Constant *Correction;
  if (auto *Scalar = llvm::dyn_cast<llvm::ConstantInt>(Multiplier)) {
    InputMask = productInputMask(Scalar, State);
    Correction = productCorrection(Scalar);
  } else {
    auto *Vector = llvm::cast<llvm::FixedVectorType>(Multiplier->getType());
    llvm::SmallVector<llvm::Constant *, 16> Masks, Corrections;
    for (unsigned Lane = 0; Lane < Vector->getNumElements(); ++Lane) {
      auto *LaneMultiplier = llvm::cast<llvm::ConstantInt>(Multiplier->getAggregateElement(Lane));
      Masks.push_back(productInputMask(LaneMultiplier, State));
      Corrections.push_back(productCorrection(LaneMultiplier));
    }
    InputMask = llvm::ConstantVector::get(Masks);
    Correction = llvm::ConstantVector::get(Corrections);
  }
  // The pivot flips the product's high bit. Higher input bits in the mask
  // are discarded by multiplication modulo 2^N. A contiguous scalar mask
  // can lower to an AArch64 logical immediate.
  auto *Adjusted = Builder.CreateXor(Input, InputMask, "native.mix.shifted");
  auto *Product = Builder.CreateMul(Adjusted, Multiplier, "native.mix.product");
  return Builder.CreateXor(Product, Correction);
}

static bool hasNonzeroConstantMultiplier(const llvm::BinaryOperator &Operation) {
  if (Operation.getOpcode() != llvm::Instruction::Mul)
    return false;
  return literalMultiplier(Operation.getOperand(0)) ||
         literalMultiplier(Operation.getOperand(1));
}

static bool hasRequiredMixOperands(const llvm::BinaryOperator &Operation) {
  // Constant products use every nonconstant operand once. Shift identities
  // reuse only the shift count. Other identities can repeat either operand.
  return hasNonzeroConstantMultiplier(Operation) ||
         (llvm::isGuaranteedNotToBeUndefOrPoison(Operation.getOperand(1)) &&
          (Operation.isShift() ||
           llvm::isGuaranteedNotToBeUndefOrPoison(Operation.getOperand(0))));
}

static unsigned shiftMaskableBits(const llvm::BinaryOperator &Operation,
                                  unsigned Count) {
  unsigned Width = Operation.getType()->getScalarSizeInBits();
  // Left shifts with nsw must also preserve the bit that becomes the sign.
  bool PreserveSign = Operation.getOpcode() == llvm::Instruction::Shl &&
                      Operation.hasNoSignedWrap() && Count != 0;
  return Width - Count - PreserveSign;
}

static bool canPreserveFlaggedShift(const llvm::BinaryOperator &Operation) {
  if (!Operation.isShift())
    return false;
  auto *Count = llvm::dyn_cast<llvm::Constant>(Operation.getOperand(1));
  if (!Count)
    return false;
  auto *Type = Operation.getType();
  unsigned Width = Type->getScalarSizeInBits();
  if (auto *Vector = llvm::dyn_cast<llvm::FixedVectorType>(Type)) {
    bool HasMaskableShift = false;
    for (unsigned I = 0; I < Vector->getNumElements(); ++I) {
      auto *Lane = llvm::dyn_cast_or_null<llvm::ConstantInt>(
          Count->getAggregateElement(I));
      if (!Lane || Lane->getZExtValue() >= Width)
        return false;
      unsigned Shift = Lane->getZExtValue();
      HasMaskableShift |= Shift != 0 && shiftMaskableBits(Operation, Shift) != 0;
    }
    return HasMaskableShift;
  }
  auto *Scalar = llvm::dyn_cast<llvm::ConstantInt>(Count);
  return Scalar && !Scalar->isZero() && Scalar->getZExtValue() < Width &&
         shiftMaskableBits(Operation, Scalar->getZExtValue()) != 0;
}

static llvm::Constant *flaggedShiftMask(const llvm::BinaryOperator &Operation,
                                        llvm::Constant *Count,
                                        const llvm::APInt &Bits) {
  auto MaskLane = [&](llvm::ConstantInt *Lane) {
    unsigned Shift = Lane->getZExtValue();
    auto Mask = Bits;
    unsigned Maskable = shiftMaskableBits(Operation, Shift);
    if (Maskable == 0)
      return llvm::ConstantInt::get(Lane->getType(), 0);
    if (Operation.getOpcode() == llvm::Instruction::Shl) {
      // Keep discarded high bits for nuw and the result's sign bit for nsw.
      Mask.clearHighBits(Mask.getBitWidth() - Maskable);
      if (Mask.isZero())
        Mask.setBit(Maskable - 1);
    } else {
      // Exact right shifts must keep the discarded low bits.
      Mask.clearLowBits(Shift);
      if (Mask.isZero())
        Mask.setBit(Mask.getBitWidth() - 1);
    }
    return llvm::ConstantInt::get(Lane->getType(), Mask);
  };
  if (auto *Scalar = llvm::dyn_cast<llvm::ConstantInt>(Count))
    return MaskLane(Scalar);
  auto *Type = llvm::cast<llvm::FixedVectorType>(Count->getType());
  llvm::SmallVector<llvm::Constant *, 16> Lanes;
  for (unsigned I = 0; I < Type->getNumElements(); ++I)
    Lanes.push_back(MaskLane(llvm::cast<llvm::ConstantInt>(
        Count->getAggregateElement(I))));
  return llvm::ConstantVector::get(Lanes);
}

static llvm::Value *absorbProductCorrection(llvm::BinaryOperator &Original,
                                            llvm::BinaryOperator &Correction) {
  if (!Original.hasOneUse())
    return &Correction;
  auto *User = llvm::dyn_cast<llvm::BinaryOperator>(*Original.user_begin());
  if (!User || User->getParent() != Original.getParent() ||
      User->hasPoisonGeneratingFlags())
    return &Correction;
  unsigned Opcode = User->getOpcode();
  if (Opcode != llvm::Instruction::Add && Opcode != llvm::Instruction::Sub &&
      Opcode != llvm::Instruction::Xor)
    return &Correction;
  unsigned OtherIndex = User->getOperand(0) == &Original ? 1 : 0;
  auto *Other = User->getOperand(OtherIndex);
  auto *Sign = llvm::cast<llvm::Constant>(Correction.getOperand(1));
  // A sign-bit toggle can be supplied by either input. Fold it into an
  // existing immediate to keep it off the product's dependency chain.
  if (auto *Constant = integerLiteral(Other)) {
    User->setOperand(OtherIndex, llvm::ConstantExpr::getXor(Constant, Sign));
  } else if (auto *Xor = llvm::dyn_cast<llvm::BinaryOperator>(Other);
             Xor && Xor->getOpcode() == llvm::Instruction::Xor && Xor->hasOneUse()) {
    auto *Constant = integerLiteral(Xor->getOperand(1));
    if (!Constant)
      return &Correction;
    Xor->setOperand(1, llvm::ConstantExpr::getXor(Constant, Sign));
  } else {
    return &Correction;
  }
  return Correction.getOperand(0);
}

static llvm::Value *buildMixing(llvm::IRBuilder<> &Builder,
                         const llvm::BinaryOperator &Operation,
                         llvm::Value *Left, llvm::Value *Right,
                         uint64_t &State) {
  auto *Type = Operation.getType();
  uint64_t Choice = nextRandom(State);
  bool Alternate = Choice & 1;
  // Add/subtract/and/or each pick one of three exact identities (multiply, xor and the shifts keep
  // their own selection). A wider pool only enlarges the space of shapes a pattern matcher must
  // recognise; every arm is an equality modulo 2^N, so the computed value never changes. The third
  // forms use ~x == -x - 1, e.g. (left & ~right) - (~left & right) == left - right.
  unsigned Pick = Choice % 3;

  // Each identity is an equality on N-bit words, with arithmetic modulo 2^N.
  // Some identities use both inputs twice, so their operands must be defined.
  switch (Operation.getOpcode()) {
  case llvm::Instruction::Add: {
    if (Pick == 0) {
      auto *Union = Builder.CreateOr(Left, Right, "native.mix.union");
      auto *Common = Builder.CreateAnd(Left, Right, "native.mix.common");
      return Builder.CreateAdd(Union, Common);
    }
    if (Pick == 1) {
      auto *Different = Builder.CreateXor(Left, Right, "native.mix.different");
      auto *Common = Builder.CreateAnd(Left, Right, "native.mix.common");
      auto *Carry = Builder.CreateShl(Common, 1, "native.mix.carry");
      return Builder.CreateAdd(Different, Carry);
    }
    // left + right == 2 * (left | right) - (left ^ right)
    auto *Union = Builder.CreateOr(Left, Right, "native.mix.union");
    auto *Different = Builder.CreateXor(Left, Right, "native.mix.different");
    auto *Doubled = Builder.CreateShl(Union, 1, "native.mix.doubled");
    return Builder.CreateSub(Doubled, Different);
  }
  case llvm::Instruction::Sub: {
    if (Pick == 0) {
      auto *Different = Builder.CreateXor(Left, Right, "native.mix.different");
      auto *Complement = Builder.CreateNot(Left, "native.mix.complement");
      auto *Borrow = Builder.CreateAnd(Complement, Right, "native.mix.borrow");
      auto *Carry = Builder.CreateShl(Borrow, 1, "native.mix.carry");
      return Builder.CreateSub(Different, Carry);
    }
    if (Pick == 1) {
      auto *Complement = Builder.CreateNot(Left, "native.mix.complement");
      auto *Sum = Builder.CreateAdd(Complement, Right, "native.mix.sum");
      return Builder.CreateNot(Sum);
    }
    // left - right == (left & ~right) - (~left & right)
    auto *Complement = Builder.CreateNot(Right, "native.mix.complement");
    auto *Keep = Builder.CreateAnd(Left, Complement, "native.mix.keep");
    auto *Negated = Builder.CreateNot(Left, "native.mix.negated");
    auto *Drop = Builder.CreateAnd(Negated, Right, "native.mix.drop");
    return Builder.CreateSub(Keep, Drop);
  }
  case llvm::Instruction::Mul: {
    if (auto *Multiplier = literalMultiplier(Right))
      return buildConstantProduct(Builder, Left, Multiplier, State);
    if (auto *Multiplier = literalMultiplier(Left))
      return buildConstantProduct(Builder, Right, Multiplier, State);
    if (Alternate) {
      unsigned Width = Type->getScalarSizeInBits();
      auto Mask = llvm::APInt(64, nextRandom(State)).zextOrTrunc(Width);
      Mask.clearBit(0);
      if (Mask.isZero())
        Mask = llvm::APInt(64, UINT64_C(0x5555555555555554)).zextOrTrunc(Width);
      return buildSplitProduct(Builder, Left, Right, Mask);
    }
    return buildOffsetProduct(Builder, Left, Right,
                              encodingFactor(Type->getScalarSizeInBits(), State),
                              "native.mix");
  }
  case llvm::Instruction::And: {
    if (Pick == 0) {
      auto *Sum = Builder.CreateAdd(Left, Right, "native.mix.sum");
      auto *Union = Builder.CreateOr(Left, Right, "native.mix.union");
      return Builder.CreateSub(Sum, Union);
    }
    if (Pick == 1) {
      auto *Union = Builder.CreateOr(Left, Right, "native.mix.union");
      auto *Different = Builder.CreateXor(Left, Right, "native.mix.different");
      return Builder.CreateXor(Union, Different);
    }
    // left & right == right - (~left & right)
    auto *Negated = Builder.CreateNot(Left, "native.mix.negated");
    auto *Drop = Builder.CreateAnd(Negated, Right, "native.mix.drop");
    return Builder.CreateSub(Right, Drop);
  }
  case llvm::Instruction::Or: {
    if (Pick == 0) {
      auto *Sum = Builder.CreateAdd(Left, Right, "native.mix.sum");
      auto *Common = Builder.CreateAnd(Left, Right, "native.mix.common");
      return Builder.CreateSub(Sum, Common);
    }
    if (Pick == 1) {
      auto *Common = Builder.CreateAnd(Left, Right, "native.mix.common");
      auto *Different = Builder.CreateXor(Left, Right, "native.mix.different");
      return Builder.CreateOr(Different, Common);
    }
    // left | right == left + (~left & right)
    auto *Negated = Builder.CreateNot(Left, "native.mix.negated");
    auto *Extra = Builder.CreateAnd(Negated, Right, "native.mix.extra");
    return Builder.CreateAdd(Left, Extra);
  }
  case llvm::Instruction::Xor: {
    unsigned Width = Type->getScalarSizeInBits();
    auto Bits = llvm::APInt(64, Choice).zextOrTrunc(Width);
    if (Bits.isZero() || Bits.isAllOnes())
      Bits = llvm::APInt(64, UINT64_C(0x5a5a5a5a5a5a5a5a)).zextOrTrunc(Width);
    auto *Key = llvm::ConstantInt::get(Type, Bits);
    auto *Keyed = Builder.CreateXor(Left, Key, "native.mix.keyed");
    auto *Sum = Builder.CreateAdd(Keyed, Right, "native.mix.sum");
    auto *Combined = Builder.CreateBinOp(
        Alternate ? llvm::Instruction::And : llvm::Instruction::Or,
        Keyed, Right, "native.mix.combined");
    auto *Doubled = Builder.CreateShl(Combined, 1, "native.mix.doubled");
    // Both sum - 2*and and 2*or - sum compute Keyed ^ Right.
    auto *Different = Alternate ? Builder.CreateSub(Sum, Doubled)
                                : Builder.CreateSub(Doubled, Sum);
    return Builder.CreateXor(Different, Key);
  }
  case llvm::Instruction::Shl:
  case llvm::Instruction::LShr:
  case llvm::Instruction::AShr: {
    auto Opcode = Operation.getOpcode();
    unsigned Width = Type->getScalarSizeInBits();
    auto Bits = llvm::APInt(64, nextRandom(State)).zextOrTrunc(Width);
    bool Flagged = Operation.hasPoisonGeneratingFlags();
    if (!Flagged && Bits.isZero())
      Bits.setAllBits();
    auto *Mask = Flagged
        ? flaggedShiftMask(Operation, llvm::cast<llvm::Constant>(Right), Bits)
        : llvm::ConstantInt::get(Type, Bits);
    auto *Masked = Builder.CreateXor(Left, Mask, "native.mix.masked");
    llvm::Value *Shifted;
    if (Flagged) {
      // Keep poison-generating flags even on constant operands.
      auto *WithFlags = llvm::BinaryOperator::Create(Opcode, Masked, Right);
      WithFlags->copyIRFlags(&Operation);
      Shifted = Builder.Insert(WithFlags, "native.mix.shifted");
    } else {
      Shifted = Builder.CreateBinOp(Opcode, Masked, Right, "native.mix.shifted");
    }
    // Shifts distribute over XOR in each lane, including sign extension.
    // Retaining the count preserves poison for out-of-range lanes.
    auto *Correction = Builder.CreateBinOp(Opcode, Mask, Right, "native.mix.correction");
    return Builder.CreateXor(Shifted, Correction);
  }
  default:
    llvm_unreachable("unsupported native-mix operation");
  }
}

static llvm::Instruction *moveProductCorrection(
    llvm::IRBuilder<> &Builder, llvm::Value *&Input, llvm::Value *&Other,
    llvm::SmallPtrSetImpl<llvm::Value *> &ProductCorrections) {
  auto *Correction = llvm::dyn_cast<llvm::BinaryOperator>(Input);
  if (!Correction || !ProductCorrections.contains(Correction) ||
      !Correction->hasOneUse())
    return nullptr;
  // Toggling the high bit adds or subtracts the same value modulo 2^N.
  // For add, sub, and xor either input can supply the correction. Move it
  // to the independent input so it can execute in parallel with the product.
  ProductCorrections.erase(Correction);
  Input = Correction->getOperand(0);
  Other = Builder.CreateXor(Other, Correction->getOperand(1), "native.mix.rebased");
  return Correction;
}

static std::optional<unsigned> findGuard(const llvm::BinaryOperator &Operation,
                                  bool IsRoute) {
  if (Operation.getParent()->hasAddressTaken())
    return std::nullopt;
  // A branch on poison or undef would add undefined behavior. A noundef
  // argument supplies a defined branch input for every valid call. Route can
  // also use a nonconstant operand proved defined by LLVM ValueTracking.
  for (unsigned Index = 0; Index < Operation.getNumOperands(); ++Index) {
    auto *Operand = Operation.getOperand(Index);
    if (IsRoute) {
      if (!llvm::isa<llvm::Constant>(Operand) &&
          llvm::isGuaranteedNotToBeUndefOrPoison(Operand))
        return Index;
      continue;
    }
    auto *Argument = llvm::dyn_cast<llvm::Argument>(Operand);
    if (Argument && Argument->hasAttribute(llvm::Attribute::NoUndef))
      return Index;
  }
  return std::nullopt;
}

bool rewriteIntegerOperations(llvm::Function &Function,
                              const TransformOptions &Config,
                              RewriteStatistics &Statistics) {
  bool IsEncode = Config.Kind == Transform::Encode;
  bool IsMix = Config.Kind == Transform::Mix;
  bool IsRoute = Config.Kind == Transform::Route;
  bool UseBranches = IsRoute || Config.Kind == Transform::Diversify;
  if ((UseBranches && !canDiversify(Function, IsRoute)) ||
      Function.hasFnAttribute(llvm::Attribute::Naked)) {
    ++Statistics.UnsafeControlFlowFunctions;
    return false;
  }

  struct Site {
    llvm::BinaryOperator *Operation;
    std::optional<unsigned> GuardOperand;
    unsigned Order;
  };
  // Splitting the entry block must leave static allocas and entry-only
  // intrinsics in that block. Sites among the entry setup stay unchanged.
  auto *LastSetup = UseBranches ? lastEntrySetup(Function) : nullptr;
  llvm::SmallVector<Site, 8> Sites;
  uint64_t Selection = functionState(Function, Config.Seed) ^ UINT64_C(0x665ae8d24da39b7f);
  unsigned Eligible = 0;
  for (llvm::Instruction &Instruction : llvm::instructions(Function)) {
    auto *Operation = llvm::dyn_cast<llvm::BinaryOperator>(&Instruction);
    if (!Operation)
      continue;
    unsigned Opcode = Operation->getOpcode();
    if (!isArithmetic(Opcode) &&
        !(IsMix && (isBitwise(Opcode) || Operation->isShift())))
      continue;
    ++Statistics.CandidateSites;

    auto *Type = Operation->getType();
    auto *Vector = llvm::dyn_cast<llvm::FixedVectorType>(Type);
    bool HasSupportedVector = (IsEncode || IsMix) && Vector &&
                              Vector->getNumElements() <= 16 &&
                              hasSupportedWidth(Vector->getElementType());
    if (!hasSupportedWidth(Type) && !HasSupportedVector) {
      ++Statistics.TypeFilteredSites;
      continue;
    }
    if (Operation->hasPoisonGeneratingFlags() &&
        !(IsMix && canPreserveFlaggedShift(*Operation))) {
      ++Statistics.FlagFilteredSites;
      continue;
    }
    if (IsMix && !hasRequiredMixOperands(*Operation)) {
      ++Statistics.UndefinedOperandSites;
      continue;
    }
    if (UseBranches &&
        (Operation->getParent()->isEHPad() ||
         Operation->getParent()->hasAddressTaken() ||
         (LastSetup && Operation->getParent() == LastSetup->getParent() &&
          Operation->comesBefore(LastSetup)))) {
      ++Statistics.UnsafeBlockSites;
      continue;
    }
    auto GuardOperand =
        UseBranches ? findGuard(*Operation, IsRoute) : std::nullopt;
    if (UseBranches && !GuardOperand) {
      ++Statistics.GuardFilteredSites;
      continue;
    }
    ++Statistics.EligibleSites;
    Site Candidate{Operation, GuardOperand, Eligible++};
    if (Sites.size() < Config.MaxSites) {
      Sites.push_back(Candidate);
      continue;
    }
    ++Statistics.CapSkippedSites;
    if (Config.MaxSites != 0) {
      // Sample the bounded set across the entire function.
      uint64_t Slot = nextRandom(Selection) % Eligible;
      if (Slot < Config.MaxSites)
        Sites[Slot] = Candidate;
    }
  }

  // Rewrites of earlier definitions update operands used by later sites.
  std::sort(Sites.begin(), Sites.end(),
            [](const Site &A, const Site &B) { return A.Order < B.Order; });
  uint64_t State = functionState(Function, Config.Seed);
  llvm::SmallPtrSet<llvm::Value *, 8> ProductCorrections;

  for (const auto &[Operation, GuardOperand, Order] : Sites) {
    llvm::IRBuilder<> Builder(Operation);
    Builder.SetCurrentDebugLocation(Operation->getDebugLoc());
    llvm::Value *Result;
    llvm::Instruction *Correction = nullptr;
    if (GuardOperand) {
      // Earlier ordered rewrites can replace an operand of this site.
      Result = branchOperation(
          *Operation, *Operation->getOperand(*GuardOperand), State, IsRoute);
    } else if (IsMix) {
      auto *Left = Operation->getOperand(0);
      auto *Right = Operation->getOperand(1);
      auto Opcode = Operation->getOpcode();
      if (Opcode == llvm::Instruction::Add || Opcode == llvm::Instruction::Sub ||
          Opcode == llvm::Instruction::Xor) {
        Correction = moveProductCorrection(Builder, Left, Right, ProductCorrections);
        if (!Correction)
          Correction = moveProductCorrection(Builder, Right, Left, ProductCorrections);
      }
      Result = buildMixing(Builder, *Operation, Left, Right, State);
      // Constant multiplication is the only product form with an XOR result.
      auto *Binary = llvm::dyn_cast<llvm::BinaryOperator>(Result);
      if (Opcode == llvm::Instruction::Mul && Binary &&
          Binary->getOpcode() == llvm::Instruction::Xor) {
        Result = absorbProductCorrection(*Operation, *Binary);
        if (Result == Binary)
          ProductCorrections.insert(Binary);
        else
          Binary->eraseFromParent();
      }
    } else {
      Result = buildEncoding(Builder, *Operation,
          encodingFactor(Operation->getType()->getScalarSizeInBits(), State));
    }
    if (auto *ResultInstruction = llvm::dyn_cast<llvm::Instruction>(Result))
      ResultInstruction->takeName(Operation);
    Operation->replaceAllUsesWith(Result);
    Operation->eraseFromParent();
    if (Correction)
      Correction->eraseFromParent();
  }
  Statistics.TransformedSites += static_cast<unsigned>(Sites.size());
  if (!Sites.empty())
    ++Statistics.ChangedFunctions;
  return !Sites.empty();
}

} // namespace nativeobfuscator
