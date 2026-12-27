#include "NativeTransforms.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/MathExtras.h"
#include "llvm/Transforms/Scalar/Reg2Mem.h"

#include <algorithm>
#include <optional>
#include <utility>

namespace nativeobfuscator {

#if LLVM_VERSION_MAJOR >= 23
using ConditionalBranch = llvm::CondBrInst;
#else
using ConditionalBranch = llvm::BranchInst;
#endif

template <typename InstructionType>
static auto *conditionalBranch(InstructionType *Instruction) {
  auto *Branch = llvm::dyn_cast<ConditionalBranch>(Instruction);
  return Branch && Branch->getNumSuccessors() == 2 ? Branch : nullptr;
}

static bool isBranch(const llvm::Instruction *Instruction) {
#if LLVM_VERSION_MAJOR >= 23
  return llvm::isa<llvm::CondBrInst, llvm::UncondBrInst>(Instruction);
#else
  return llvm::isa<llvm::BranchInst>(Instruction);
#endif
}

bool canDiversify(const llvm::Function &Function, bool IsRoute) {
  if (Function.hasPersonalityFn() || Function.isPresplitCoroutine() ||
      Function.hasFnAttribute("native-no-control-flow") ||
      Function.hasFnAttribute(llvm::Attribute::Convergent) ||
      Function.hasFnAttribute(llvm::Attribute::Naked))
    return false;
  if (IsRoute && (Function.hasGC() ||
                  Function.hasFnAttribute(llvm::Attribute::ReturnsTwice)))
    return false;
  for (const llvm::Instruction &Instruction : llvm::instructions(Function)) {
    if (llvm::isa<llvm::CallBrInst, llvm::IndirectBrInst>(Instruction))
      return false;
    if (auto *Call = llvm::dyn_cast<llvm::CallBase>(&Instruction);
        Call && (Call->isConvergent() ||
                 (IsRoute && Call->hasFnAttr(llvm::Attribute::ReturnsTwice))))
      return false;
  }
  return true;
}

static bool isEntrySetupIntrinsic(const llvm::Instruction &Instruction) {
  auto *Call = llvm::dyn_cast<llvm::IntrinsicInst>(&Instruction);
  return Call && (Call->getIntrinsicID() == llvm::Intrinsic::localescape ||
                  Call->getIntrinsicID() == llvm::Intrinsic::gcroot);
}

const llvm::Instruction *lastEntrySetup(const llvm::Function &Function) {
  const llvm::Instruction *LastSetup = nullptr;
  for (const auto &Instruction : Function.getEntryBlock()) {
    auto *Alloca = llvm::dyn_cast<llvm::AllocaInst>(&Instruction);
    if ((Alloca && Alloca->isStaticAlloca()) ||
        isEntrySetupIntrinsic(Instruction))
      LastSetup = &Instruction;
  }
  return LastSetup;
}

llvm::PHINode *branchOperation(llvm::BinaryOperator &Operation,
                               llvm::Value &Guard, uint64_t &State,
                               bool IsRoute) {
  auto *Initial = Operation.getParent();
  auto *Join = Initial->splitBasicBlock(Operation.getIterator(),
                                        IsRoute ? "native.route.join"
                                                : "native.diversify.join");
  auto *Function = Initial->getParent();
  auto &Context = Function->getContext();
  auto *First = llvm::BasicBlock::Create(
      Context, IsRoute ? "native.route.first" : "native.diversify.plain",
      Function, Join);
  auto *Second = llvm::BasicBlock::Create(
      Context, IsRoute ? "native.route.second" : "native.diversify.encoded",
      Function, Join);
  auto *Type = llvm::cast<llvm::IntegerType>(Operation.getType());
  unsigned Width = Type->getBitWidth();

  Initial->getTerminator()->eraseFromParent();
  llvm::IRBuilder<> Builder(Initial);
  Builder.SetCurrentDebugLocation(Operation.getDebugLoc());
  unsigned Shift = nextRandom(State) % (IsRoute ? Width : Width - 3);
  auto *Mask = llvm::ConstantInt::get(
      Type, (IsRoute ? UINT64_C(1) : UINT64_C(15)) << Shift);
  auto *Masked = Builder.CreateAnd(&Guard, Mask);
  // Four zero bits occur once per sixteen uniformly distributed inputs.
  // Keep the inexpensive path favored when lowering the control flow.
  auto *Weights =
      IsRoute ? nullptr : llvm::MDBuilder(Context).createBranchWeights(1, 15);
  Builder.CreateCondBr(Builder.CreateIsNull(Masked), Second, First, Weights);

  auto BuildEncoded = [&](const llvm::APInt &Factor) {
    if (IsRoute && Operation.getOpcode() == llvm::Instruction::Mul) {
      // The guard is defined. Use the other operand once per executed path.
      auto *Other =
          Operation.getOperand(Operation.getOperand(0) == &Guard ? 1 : 0);
      return buildOffsetProduct(Builder, Other, &Guard, Factor, "native.route");
    }
    return buildEncoding(Builder, Operation, Factor);
  };

  Builder.SetInsertPoint(First);
  Builder.SetCurrentDebugLocation(Operation.getDebugLoc());
  llvm::APInt FirstFactor =
      IsRoute ? encodingFactor(Width, State) : llvm::APInt(Width, 1);
  auto *FirstResult = IsRoute ? BuildEncoded(FirstFactor)
                              : Builder.CreateBinOp(Operation.getOpcode(),
                                                    Operation.getOperand(0),
                                                    Operation.getOperand(1));
  Builder.CreateBr(Join);

  Builder.SetInsertPoint(Second);
  Builder.SetCurrentDebugLocation(Operation.getDebugLoc());
  auto SecondFactor = encodingFactor(Width, State);
  if (SecondFactor == FirstFactor)
    SecondFactor = llvm::APInt(Width, FirstFactor == 3 ? 5 : 3);
  auto *SecondResult = BuildEncoded(SecondFactor);
  Builder.CreateBr(Join);

  Builder.SetInsertPoint(&Operation);
  auto *Result = Builder.CreatePHI(Type, 2);
  Result->addIncoming(FirstResult, First);
  Result->addIncoming(SecondResult, Second);
  return Result;
}

enum class DispatchSafety { Safe, UnsupportedControlFlow, UnsupportedType, SpillBudget };

static bool needsDispatchSpill(const llvm::Instruction &Instruction) {
  if (Instruction.getType()->isVoidTy() ||
      (llvm::isa<llvm::AllocaInst>(Instruction) && Instruction.getParent()->isEntryBlock()))
    return false;
  if (llvm::isa<llvm::PHINode>(Instruction))
    return true;
  return llvm::any_of(Instruction.users(), [&](const llvm::User *User) {
    const auto *Use = llvm::dyn_cast<llvm::Instruction>(User);
    return Use && (llvm::isa<llvm::PHINode>(Use) || Use->getParent() != Instruction.getParent());
  });
}

static DispatchSafety assessDispatch(const llvm::Function &Function) {
  if (!canDiversify(Function, true) ||
      Function.hasFnAttribute(llvm::Attribute::Speculatable))
    return DispatchSafety::UnsupportedControlFlow;
  // Reserve room for the legacy state word as well. These are limits on
  // demotion, independent of the number of original CFG sites.
  constexpr uint64_t SpillByteLimit = 16 * 1024;
  constexpr unsigned SpillAccessLimit = 1024;
  uint64_t SpillBytes = 4;
  unsigned SpillAccesses = 0;
  auto &Layout = Function.getParent()->getDataLayout();
  for (const auto &Block : Function) {
    auto *End = Block.getTerminator();
    if (Block.hasAddressTaken() || Block.isEHPad() ||
        (!isBranch(End) &&
         !llvm::isa<llvm::SwitchInst, llvm::ReturnInst, llvm::UnreachableInst>(End)))
      return DispatchSafety::UnsupportedControlFlow;
    bool EntryAlloca = Block.isEntryBlock();
    for (const auto &Instruction : Block) {
      if (auto *Alloca = llvm::dyn_cast<llvm::AllocaInst>(&Instruction)) {
        if (!EntryAlloca || !Alloca->isStaticAlloca() || Alloca->isSwiftError() ||
            Alloca->isUsedWithInAlloca())
          return DispatchSafety::UnsupportedControlFlow;
      } else {
        EntryAlloca = false;
      }
      if (auto *Call = llvm::dyn_cast<llvm::CallInst>(&Instruction)) {
        auto *Callee = Call->getCalledFunction();
        if (Call->isMustTailCall() || Call->isInlineAsm() ||
            Call->hasOperandBundles() || isEntrySetupIntrinsic(*Call) ||
            (Callee && Callee->isIntrinsic() && !Call->doesNotAccessMemory() &&
             !llvm::isa<llvm::AssumeInst, llvm::MemIntrinsic>(Call)))
          return DispatchSafety::UnsupportedControlFlow;
      }
      // RegToMem can try to spill a live register with a type that the
      // assembler or backend does not allow on the stack.
      auto *Type = Instruction.getType();
      if (Type->isTokenTy() || Type->isX86_AMXTy() ||
          Type->containsNonLocalTargetExtType())
        return DispatchSafety::UnsupportedType;
      if (!needsDispatchSpill(Instruction))
        continue;
      if (!Type->isSized())
        return DispatchSafety::UnsupportedType;
      auto Size = Layout.getTypeAllocSize(Type);
      uint64_t VScale = 1;
      if (Size.isScalable()) {
        auto Range = Function.getFnAttribute(llvm::Attribute::VScaleRange);
        auto Upper = Range.isValid() ? Range.getVScaleRangeMax() : std::nullopt;
        if (Function.getParent()->getTargetTriple().isAArch64())
          VScale = std::min(Upper.value_or(16), 16u);
        else if (Upper)
          VScale = *Upper;
        else
          return DispatchSafety::UnsupportedType;
      }
      auto *Phi = llvm::dyn_cast<llvm::PHINode>(&Instruction);
      // A cross-block PHI result can get a slot in each RegToMem phase.
      unsigned Slots = Phi ? 2 : 1;
      uint64_t Alignment = Layout.getPrefTypeAlign(Type).value();
      auto RemainingBytes = (SpillByteLimit - SpillBytes) / Slots;
      if (Alignment > RemainingBytes ||
          Size.getKnownMinValue() > (RemainingBytes - Alignment) / VScale)
        return DispatchSafety::SpillBudget;
      SpillBytes += Slots * (Size.getKnownMinValue() * VScale + Alignment);
      // Charge by use edge, plus one store for a register or each PHI input.
      unsigned Costs = Instruction.getNumUses() + (Phi ? Phi->getNumIncomingValues() + 2 : 1);
      if (Costs > SpillAccessLimit - SpillAccesses)
        return DispatchSafety::SpillBudget;
      SpillAccesses += Costs;
    }
  }
  return DispatchSafety::Safe;
}

static bool normalizeDuplicateEdges(llvm::Function &Function) {
  bool Changed = false;
  for (auto &Block : Function) {
    if (auto *Branch = conditionalBranch(Block.getTerminator());
        Branch && Branch->getSuccessor(0) == Branch->getSuccessor(1)) {
      auto *Destination = Branch->getSuccessor(0);
      // The verifier requires identical PHI values on duplicate edges.
      Destination->removePredecessor(&Block, /*KeepOneInputPHIs=*/true);
      llvm::IRBuilder<> Builder(Branch);
      Builder.SetCurrentDebugLocation(Branch->getDebugLoc());
      Builder.CreateBr(Destination);
      Branch->eraseFromParent();
      Changed = true;
      continue;
    }
    auto *Switch = llvm::dyn_cast<llvm::SwitchInst>(Block.getTerminator());
    if (!Switch)
      continue;
    auto *Default = Switch->getDefaultDest();
    llvm::SwitchInstProfUpdateWrapper Cases(*Switch);
    for (auto Case = Switch->case_begin(); Case != Switch->case_end();) {
      if (Case->getCaseSuccessor() != Default) {
        ++Case;
        continue;
      }
      // Duplicate edges from one block carry the same PHI values. Keep the
      // default edge and remove just one incoming value for this case.
      Default->removePredecessor(&Block, /*KeepOneInputPHIs=*/true);
      Case = Cases.removeCase(Case);
      Changed = true;
    }
  }
  return Changed;
}

constexpr llvm::StringLiteral DispatchMarker = "nativeobfuscator.dispatch";
// A per-block dispatch token. In switch mode it is a 32-bit label (ConstantInt);
// in indirectbr mode it is ptrtoint(blockaddress(block)) (a ConstantExpr). Both
// are llvm::Constant, so transitionState's selects work either way; the switch
// paths narrow back to ConstantInt where a case value is required.
using DispatchLabels = llvm::DenseMap<llvm::BasicBlock *, llvm::Constant *>;

static llvm::Value *transitionState(llvm::IRBuilder<> &Builder,
                                   llvm::Instruction *End,
                                   const DispatchLabels &States) {
  if (auto *Branch = conditionalBranch(End))
    return Builder.CreateSelect(Branch->getCondition(),
                                States.lookup(Branch->getSuccessor(0)),
                                States.lookup(Branch->getSuccessor(1)));
  if (auto *Switch = llvm::dyn_cast<llvm::SwitchInst>(End)) {
    llvm::Value *State = States.lookup(Switch->getDefaultDest());
    for (auto Case : Switch->cases()) {
      // Only one comparison can match a defined selector.
      auto *Matches = Builder.CreateICmpEQ(Switch->getCondition(), Case.getCaseValue());
      State = Builder.CreateSelect(Matches, States.lookup(Case.getCaseSuccessor()), State);
    }
    return State;
  }
  return isBranch(End) ? States.lookup(End->getSuccessor(0)) : nullptr;
}

static void buildPartitionedDispatch(llvm::BasicBlock &Entry, llvm::BasicBlock *First,
                                     llvm::BasicBlock *Invalid,
                                     llvm::ArrayRef<llvm::BasicBlock *> Blocks,
                                     const DispatchLabels &States, unsigned RouterCount,
                                     RewriteStatistics &Statistics) {
  struct Router {
    llvm::BasicBlock *Block;
    llvm::PHINode *State;
    llvm::SwitchInst *Switch;
  };
  auto &Context = Entry.getContext();
  llvm::SmallVector<Router, 4> Routers;
  for (unsigned I = 0; I < RouterCount; ++I) {
    auto *Block = llvm::BasicBlock::Create(Context, "dispatch.router", Entry.getParent(), First);
    llvm::IRBuilder<> Builder(Block);
    auto *State = Builder.CreatePHI(Builder.getInt32Ty(), Blocks.size(), "dispatch.token");
    auto *Switch = Builder.CreateSwitch(State, Invalid, (Blocks.size() + RouterCount - 1) / RouterCount);
    Switch->setMetadata(DispatchMarker, llvm::MDNode::get(Context, {}));
    Routers.push_back({Block, State, Switch});
  }
  Statistics.AddedRouters += RouterCount;

  llvm::DenseMap<llvm::BasicBlock *, unsigned> Partition;
  for (unsigned I = 0; I < Blocks.size(); ++I) {
    auto *Block = Blocks[I];
    unsigned Index = I % RouterCount;
    Partition[Block] = Index;
    Routers[Index].Switch->addCase(llvm::cast<llvm::ConstantInt>(States.lookup(Block)), Block);
  }

  auto &EntryRouter = Routers[Partition.lookup(First)];
  EntryRouter.State->addIncoming(States.lookup(First), &Entry);
  Entry.getTerminator()->setSuccessor(0, EntryRouter.Block);

  // Multiple edges from the same switch to one router may carry distinct
  // labels. Share one relay per destination, so each PHI predecessor has
  // exactly one token without duplicating the original switch or its cases.
  llvm::DenseMap<llvm::BasicBlock *, llvm::BasicBlock *> Relays;
  auto GetRelay = [&](llvm::BasicBlock *Destination) {
    auto [It, Inserted] = Relays.try_emplace(Destination, nullptr);
    if (Inserted) {
      auto *Relay = llvm::BasicBlock::Create(Context, "dispatch.relay", Entry.getParent(), Invalid);
      auto &Router = Routers[Partition.lookup(Destination)];
      llvm::IRBuilder<>(Relay).CreateBr(Router.Block);
      Router.State->addIncoming(States.lookup(Destination), Relay);
      It->second = Relay;
      ++Statistics.AddedRelays;
    }
    return It->second;
  };

  for (auto *Block : Blocks) {
    auto *End = Block->getTerminator();
    if (End->getNumSuccessors() == 0)
      continue;
    auto &FirstRouter = Routers[Partition.lookup(End->getSuccessor(0))];
    bool OneRouter = llvm::all_of(llvm::successors(Block), [&](auto *Destination) {
      return Routers[Partition.lookup(Destination)].Block == FirstRouter.Block;
    });
    if (OneRouter) {
      llvm::IRBuilder<> Builder(End);
      Builder.SetCurrentDebugLocation(End->getDebugLoc());
      FirstRouter.State->addIncoming(transitionState(Builder, End, States), Block);
      Builder.CreateBr(FirstRouter.Block);
      End->eraseFromParent();
    } else if (auto *Branch = conditionalBranch(End)) {
      // A conditional that spans routers contributes one predecessor to each.
      for (unsigned I = 0; I < Branch->getNumSuccessors(); ++I) {
        auto *Destination = Branch->getSuccessor(I);
        auto &Router = Routers[Partition.lookup(Destination)];
        Router.State->addIncoming(States.lookup(Destination), Block);
        Branch->setSuccessor(I, Router.Block);
      }
    } else {
      auto *Switch = llvm::cast<llvm::SwitchInst>(End);
      for (unsigned I = 0; I < Switch->getNumSuccessors(); ++I)
        Switch->setSuccessor(I, GetRelay(Switch->getSuccessor(I)));
    }
  }
  // Disconnected blocks can occupy a partition with no incoming edge.
  for (auto &Router : Routers) {
    if (Router.State->getNumIncomingValues() != 0)
      continue;
    Router.Switch->eraseFromParent();
    Router.State->eraseFromParent();
    llvm::IRBuilder<>(Router.Block).CreateUnreachable();
  }
}

bool rewriteDispatch(llvm::Function &Function,
                     llvm::FunctionAnalysisManager &Analysis,
                     const TransformOptions &Config, RewriteStatistics &Statistics) {
  if (Function.getMetadata(DispatchMarker)) {
    ++Statistics.PreviouslyChangedFunctions;
    return false;
  }
  unsigned Sites = 0;
  unsigned SwitchCases = 0;
  bool HasConditional = false;
  bool HasDecision = false;
  for (const auto &Block : Function) {
    auto *End = Block.getTerminator();
    if (auto *Switch = llvm::dyn_cast<llvm::SwitchInst>(End)) {
      if (Switch->getMetadata(DispatchMarker)) {
        ++Statistics.PreviouslyChangedFunctions;
        return false;
      }
      unsigned Cases = Switch->getNumCases();
      SwitchCases += Cases;
      Sites += std::max(1u, Cases);
      HasConditional |= Cases != 0;
      for (auto Case : Switch->cases())
        HasDecision |= Case.getCaseSuccessor() != Switch->getDefaultDest();
    } else {
      Sites += isBranch(End);
      if (auto *Branch = conditionalBranch(End)) {
        HasConditional = true;
        HasDecision |= Branch->getSuccessor(0) != Branch->getSuccessor(1);
      }
    }
  }
  if (!HasConditional)
    return false;
  Statistics.CandidateSites += Sites;
  if (Function.size() > 32 || Function.getInstructionCount() > 384 ||
      SwitchCases > 32 ||
      (Config.RouterCount > 1 && Function.size() < 2 * Config.RouterCount)) {
    Statistics.SizeFilteredSites += Sites;
    return false;
  }
  if (!HasDecision)
    return false;
  switch (assessDispatch(Function)) {
  case DispatchSafety::UnsupportedControlFlow:
    ++Statistics.UnsafeControlFlowFunctions;
    return false;
  case DispatchSafety::UnsupportedType:
    Statistics.TypeFilteredSites += Sites;
    return false;
  case DispatchSafety::SpillBudget:
    Statistics.SpillFilteredSites += Sites;
    return false;
  case DispatchSafety::Safe:
    break;
  }
  Statistics.EligibleSites += Sites;
  if (Sites > Config.MaxSites) {
    Statistics.CapSkippedSites += Sites;
    return false;
  }

  // Remove equivalent edges before RegToMem gives each its own block.
  if (normalizeDuplicateEdges(Function))
    Analysis.invalidate(Function, llvm::PreservedAnalyses::none());
  // Dispatcher edges change dominance. Demote PHIs and cross-block values
  // before replacing edges, with critical edges split for PHI stores.
  llvm::RegToMemPass().run(Function, Analysis);
  auto &Entry = Function.getEntryBlock();
  auto FirstInstruction = Entry.begin();
  while (llvm::isa<llvm::AllocaInst>(*FirstInstruction))
    ++FirstInstruction;
  auto *First = Entry.splitBasicBlock(FirstInstruction, "dispatch.first");
  auto &Context = Function.getContext();
  auto *Invalid = llvm::BasicBlock::Create(Context, "dispatch.invalid", &Function);
  llvm::IRBuilder<>(Invalid).CreateUnreachable();
  llvm::SmallVector<llvm::BasicBlock *, 32> Blocks;
  for (auto &Block : Function)
    if (&Block != &Entry && &Block != Invalid)
      Blocks.push_back(&Block);

  uint64_t State = functionState(Function, Config.Seed);
  // The computed-jump dispatcher is a single router; routers>1 keeps the switch.
  bool Indirect = Config.Indirect && Config.RouterCount == 1;
  DispatchLabels States;
  llvm::IRBuilder<> Setup(Entry.getTerminator());
  uint64_t PointerKey = 0;
  if (Indirect) {
    // Each block's token is its own address, so routing needs no label table.
    // The address is stored XOR-encoded (below) and decoded into one computed
    // indirectbr, leaving no switch table for a recovery tool to read back.
    PointerKey = nextRandom(State);
    auto *Word = Setup.getInt64Ty();
    for (auto *Block : Blocks)
      States[Block] = llvm::ConstantExpr::getPtrToInt(
          llvm::BlockAddress::get(&Function, Block), Word);
  } else {
    // Use a small linear table so every 32-bit label is valid. Older LLVM
    // DenseSet implementations reserve two integers as internal sentinels.
    llvm::SmallVector<uint32_t, 32> Used;
    for (auto *Block : Blocks) {
      uint32_t Label;
      do {
        Label = static_cast<uint32_t>(nextRandom(State));
      } while (llvm::is_contained(Used, Label));
      Used.push_back(Label);
      States[Block] = Setup.getInt32(Label);
    }
    // Diversify the labels without changing the state graph. A single XOR
    // mask preserves label uniqueness, and excluding the raw labels as mask
    // choices keeps the final labels nonzero.
    uint32_t LabelMask = static_cast<uint32_t>(nextRandom(State));
    while (LabelMask == 0 || llvm::is_contained(Used, LabelMask))
      LabelMask = static_cast<uint32_t>(nextRandom(State));
    for (auto *Block : Blocks) {
      auto Label = static_cast<uint32_t>(
          llvm::cast<llvm::ConstantInt>(States.lookup(Block))->getZExtValue());
      States[Block] = Setup.getInt32(Label ^ LabelMask);
    }
  }
  // Keep the state labels stable and vary the layout using the same seed.
  for (auto Last = Blocks.size(); Last > 1; --Last)
    std::swap(Blocks[Last - 1], Blocks[nextRandom(State) % Last]);
  for (auto *Block : Blocks)
    Block->moveBefore(Invalid);

  if (Config.RouterCount > 1) {
    buildPartitionedDispatch(Entry, First, Invalid, Blocks, States, Config.RouterCount, Statistics);
  } else if (Indirect) {
    auto *Dispatch = llvm::BasicBlock::Create(Context, "dispatch", &Function, First);
    auto *Slot = Setup.CreateAlloca(Setup.getInt64Ty(), nullptr, "dispatch.state");
    auto *Key = Setup.getInt64(PointerKey);
    auto Encode = [&](llvm::IRBuilder<> &Builder, llvm::Value *Target) {
      // A run-time XOR keeps the live block addresses out of the stored token.
      Builder.CreateStore(Builder.CreateXor(Target, Key), Slot);
    };
    Encode(Setup, States.lookup(First));
    Entry.getTerminator()->setSuccessor(0, Dispatch);
    llvm::IRBuilder<> Router(Dispatch);
    auto *Decoded = Router.CreateXor(Router.CreateLoad(Router.getInt64Ty(), Slot), Key);
    auto *Address = Router.CreateIntToPtr(Decoded, Router.getPtrTy());
    auto *Branch = Router.CreateIndirectBr(Address, Blocks.size());
    Branch->setMetadata(DispatchMarker, llvm::MDNode::get(Context, {}));
    for (auto *Block : Blocks)
      Branch->addDestination(Block);
    for (auto *Block : Blocks) {
      auto *End = Block->getTerminator();
      llvm::IRBuilder<> Transition(End);
      Transition.SetCurrentDebugLocation(End->getDebugLoc());
      if (auto *Next = transitionState(Transition, End, States)) {
        Encode(Transition, Next);
        Transition.CreateBr(Dispatch);
        End->eraseFromParent();
      }
    }
    ++Statistics.AddedRouters;
  } else {
    auto *Dispatch = llvm::BasicBlock::Create(Context, "dispatch", &Function, First);
    auto *Slot = Setup.CreateAlloca(Setup.getInt32Ty(), nullptr, "dispatch.state");
    // Ordinary private stack accesses preserve declared memory effects.
    Setup.CreateStore(States.lookup(First), Slot);
    Entry.getTerminator()->setSuccessor(0, Dispatch);
    llvm::IRBuilder<> Router(Dispatch);
    auto *Switch = Router.CreateSwitch(Router.CreateLoad(Router.getInt32Ty(), Slot),
                                       Invalid, Blocks.size());
    Switch->setMetadata(DispatchMarker, llvm::MDNode::get(Context, {}));
    for (auto *Block : Blocks) {
      Switch->addCase(llvm::cast<llvm::ConstantInt>(States.lookup(Block)), Block);
      auto *End = Block->getTerminator();
      llvm::IRBuilder<> Transition(End);
      Transition.SetCurrentDebugLocation(End->getDebugLoc());
      if (auto *Next = transitionState(Transition, End, States)) {
        Transition.CreateStore(Next, Slot);
        Transition.CreateBr(Dispatch);
        End->eraseFromParent();
      }
    }
    ++Statistics.AddedRouters;
  }
  Function.setMetadata(DispatchMarker, llvm::MDNode::get(Context, {}));
  Statistics.TransformedSites += Sites;
  ++Statistics.ChangedFunctions;
  return true;
}

static void splitComparison(ConditionalBranch &Branch,
                            llvm::ICmpInst &Comparison, uint64_t &State) {
  auto *Initial = Branch.getParent();
  auto *Join = Initial->splitBasicBlock(Branch.getIterator(),
                                       "native.compare.join");
  auto *Function = Initial->getParent();
  auto &Context = Function->getContext();
  auto *Lower = llvm::BasicBlock::Create(Context, "native.compare.lower",
                                         Function, Join);
  auto *Left = Comparison.getOperand(0);
  auto *Right = Comparison.getOperand(1);
  auto *Type = llvm::cast<llvm::IntegerType>(Left->getType());
  unsigned Width = Type->getBitWidth();
  unsigned Split = 1 + nextRandom(State) % (Width - 1);
  auto *Mask = llvm::ConstantInt::get(Type,
                                     llvm::APInt::getLowBitsSet(Width, Split));

  Initial->getTerminator()->eraseFromParent();
  llvm::IRBuilder<> Builder(Initial);
  Builder.SetCurrentDebugLocation(Branch.getDebugLoc());
  // The original comparison feeds only a branch, which already requires a
  // defined condition. Freeze before duplicating a potentially undef operand.
  if (!llvm::isGuaranteedNotToBeUndefOrPoison(Left))
    Left = Builder.CreateFreeze(Left, "native.compare.left");
  if (!llvm::isGuaranteedNotToBeUndefOrPoison(Right))
    Right = Builder.CreateFreeze(Right, "native.compare.right");
  bool Signed = Comparison.isSigned();
  auto *UpperLeft = Signed ? Builder.CreateAShr(Left, Split)
                           : Builder.CreateLShr(Left, Split);
  auto *UpperRight = Signed ? Builder.CreateAShr(Right, Split)
                            : Builder.CreateLShr(Right, Split);
  auto Predicate = Comparison.getPredicate();
  llvm::Value *UpperResult;
  if (Comparison.isEquality()) {
    // The direct edge to the join requires different upper portions.
    UpperResult = Builder.getInt1(Predicate == llvm::ICmpInst::ICMP_NE);
  } else {
    UpperResult = Builder.CreateICmp(Predicate, UpperLeft, UpperRight);
  }
  Builder.CreateCondBr(Builder.CreateICmpEQ(UpperLeft, UpperRight), Lower, Join);

  Builder.SetInsertPoint(Lower);
  Builder.SetCurrentDebugLocation(Branch.getDebugLoc());
  // Equal upper portions leave only the low bits to compare.
  auto *LowerLeft = Builder.CreateAnd(Left, Mask);
  auto *LowerRight = Builder.CreateAnd(Right, Mask);
  auto *LowerResult =
      Builder.CreateICmp(Signed ? Comparison.getUnsignedPredicate() : Predicate,
                         LowerLeft, LowerRight);
  Builder.CreateBr(Join);

  Builder.SetInsertPoint(&Branch);
  Builder.SetCurrentDebugLocation(Branch.getDebugLoc());
  auto *Result = Builder.CreatePHI(Builder.getInt1Ty(), 2, "native.compare.result");
  Result->addIncoming(UpperResult, Initial);
  Result->addIncoming(LowerResult, Lower);
  Branch.setCondition(Result);
  Comparison.eraseFromParent();
}

bool rewriteComparisons(llvm::Function &Function, const TransformOptions &Config,
                        RewriteStatistics &Statistics) {
  if (!canDiversify(Function, true)) {
    ++Statistics.UnsafeControlFlowFunctions;
    return false;
  }
  llvm::SmallVector<std::pair<unsigned, ConditionalBranch *>, 4> Sites;
  uint64_t State = functionState(Function, Config.Seed);
  uint64_t Selection = State ^ UINT64_C(0x80571eca9d23bf61);
  unsigned Eligible = 0;
  for (llvm::BasicBlock &Block : Function) {
    auto *Branch = conditionalBranch(Block.getTerminator());
    if (!Branch)
      continue;
    auto *Comparison = llvm::dyn_cast<llvm::ICmpInst>(Branch->getCondition());
    if (!Comparison)
      continue;
    ++Statistics.CandidateSites;
    auto *Type = llvm::dyn_cast<llvm::IntegerType>(Comparison->getOperand(0)->getType());
    if (!Type || Type->getBitWidth() < 2 || Type->getBitWidth() > 64) {
      ++Statistics.TypeFilteredSites;
      continue;
    }
    if (Comparison->hasSameSign()) {
      ++Statistics.FlagFilteredSites;
      continue;
    }
    auto *LeftConstant =
        llvm::dyn_cast<llvm::Constant>(Comparison->getOperand(0));
    auto *RightConstant =
        llvm::dyn_cast<llvm::Constant>(Comparison->getOperand(1));
    // Only literal integer operands can fold into the new comparisons.
    // Other constants can carry target-dependent constant expressions.
    if (!Comparison->hasOneUse() ||
        Branch->getSuccessor(0) == Branch->getSuccessor(1) ||
        (LeftConstant && RightConstant) ||
        (LeftConstant && !llvm::isa<llvm::ConstantInt>(LeftConstant)) ||
        (RightConstant && !llvm::isa<llvm::ConstantInt>(RightConstant))) {
      ++Statistics.GuardFilteredSites;
      continue;
    }
    if (Block.isEHPad() || Block.hasAddressTaken()) {
      ++Statistics.UnsafeBlockSites;
      continue;
    }
    ++Statistics.EligibleSites;
    ++Eligible;
    if (Sites.size() < Config.MaxSites) {
      Sites.emplace_back(Eligible, Branch);
      continue;
    }
    ++Statistics.CapSkippedSites;
    if (Config.MaxSites != 0) {
      auto Slot = nextRandom(Selection) % Eligible;
      if (Slot < Config.MaxSites)
        Sites[Slot] = {Eligible, Branch};
    }
  }

  llvm::sort(Sites, [](const auto &A, const auto &B) { return A.first < B.first; });
  for (const auto &Site : Sites) {
    auto *Branch = Site.second;
    splitComparison(*Branch, *llvm::cast<llvm::ICmpInst>(Branch->getCondition()), State);
  }
  Statistics.TransformedSites += static_cast<unsigned>(Sites.size());
  if (!Sites.empty())
    ++Statistics.ChangedFunctions;
  return !Sites.empty();
}

enum class ValueSite {
  Ignored, Eligible, UnsupportedType, Flags, Undefined, SiteSize, Guard
};

// Keep the per-function cap bounded while allowing later eligible sites to be
// chosen. Process selected instructions in their original definition order.
template <typename InstructionType, typename Check, typename Rewrite>
static bool rewriteValueSites(llvm::Function &Function,
                              const TransformOptions &Config,
                              RewriteStatistics &Statistics, Check CheckSite,
                              Rewrite RewriteSite) {
  if (Function.hasFnAttribute(llvm::Attribute::Naked)) {
    ++Statistics.UnsafeControlFlowFunctions;
    return false;
  }

  struct Site {
    InstructionType *Instruction;
    unsigned Order;
  };
  llvm::SmallVector<Site, 4> Sites;
  uint64_t Selection = functionState(Function, Config.Seed) ^
                       UINT64_C(0x1fe3060acb77afb3);
  unsigned Eligible = 0;
  for (auto &Instruction : llvm::instructions(Function)) {
    auto *Candidate = llvm::dyn_cast<InstructionType>(&Instruction);
    if (!Candidate)
      continue;
    ValueSite Eligibility = CheckSite(*Candidate);
    if (Eligibility == ValueSite::Ignored)
      continue;
    ++Statistics.CandidateSites;
    switch (Eligibility) {
    case ValueSite::Ignored:
      llvm_unreachable("ignored sites were filtered before counting");
    case ValueSite::UnsupportedType:
      ++Statistics.TypeFilteredSites;
      continue;
    case ValueSite::Flags:
      ++Statistics.FlagFilteredSites;
      continue;
    case ValueSite::Undefined:
      ++Statistics.UndefinedOperandSites;
      continue;
    case ValueSite::SiteSize:
      ++Statistics.SizeFilteredSites;
      continue;
    case ValueSite::Guard:
      ++Statistics.GuardFilteredSites;
      continue;
    case ValueSite::Eligible:
      break;
    }
    ++Statistics.EligibleSites;
    Site Current{Candidate, Eligible++};
    if (Sites.size() < Config.MaxSites) {
      Sites.push_back(Current);
      continue;
    }
    ++Statistics.CapSkippedSites;
    if (Config.MaxSites != 0) {
      auto Slot = nextRandom(Selection) % Eligible;
      if (Slot < Config.MaxSites)
        Sites[Slot] = Current;
    }
  }

  llvm::sort(Sites, [](const Site &A, const Site &B) { return A.Order < B.Order; });
  uint64_t State = functionState(Function, Config.Seed);
  for (const auto &Selected : Sites)
    RewriteSite(*Selected.Instruction, State);
  Statistics.TransformedSites += static_cast<unsigned>(Sites.size());
  if (!Sites.empty())
    ++Statistics.ChangedFunctions;
  return !Sites.empty();
}

static bool hasSupportedIntegerShape(llvm::Type *Type) {
  if (auto *Vector = llvm::dyn_cast<llvm::FixedVectorType>(Type);
      Vector && Vector->getNumElements() > 16)
    return false;
  return !llvm::isa<llvm::ScalableVectorType>(Type) &&
         hasSupportedWidth(Type->getScalarType());
}

static llvm::Type *selectBitType(llvm::Type *Type) {
  if (llvm::isa<llvm::ScalableVectorType>(Type))
    return nullptr;
  auto *Vector = llvm::dyn_cast<llvm::FixedVectorType>(Type);
  if (Vector && Vector->getNumElements() > 16)
    return nullptr;
  auto *Element = Type->getScalarType();
  if (auto *Integer = llvm::dyn_cast<llvm::IntegerType>(Element))
    return Integer->getBitWidth() <= 64 ? Type : nullptr;
  if (!(Element->isFloatTy() || Element->isDoubleTy()))
    return nullptr;
  auto *Bits = llvm::IntegerType::get(Element->getContext(), Element->getScalarSizeInBits());
  if (Vector)
    return llvm::FixedVectorType::get(Bits, Vector->getNumElements());
  return Bits;
}

static ValueSite checkSelect(const llvm::SelectInst &Select) {
  if (!selectBitType(Select.getType()))
    return ValueSite::UnsupportedType;
  if (Select.getType()->isFPOrFPVectorTy() && Select.getFastMathFlags().any())
    return ValueSite::Flags;
  // The bitwise mux reads both inputs. A select need only define the input
  // chosen by its condition. Prove every arm and condition bit is defined.
  for (const auto &Operand : Select.operands())
    if (!llvm::isGuaranteedNotToBeUndefOrPoison(Operand))
      return ValueSite::Undefined;
  if (llvm::isa<llvm::Constant>(Select.getCondition()) ||
      Select.getTrueValue() == Select.getFalseValue())
    return ValueSite::Guard;
  return ValueSite::Eligible;
}

static llvm::APInt nonzeroMask(unsigned Width, uint64_t &State) {
  auto Mask = llvm::APInt(64, nextRandom(State)).zextOrTrunc(Width);
  if (Mask.isZero())
    Mask.setAllBits();
  return Mask;
}

static llvm::Constant *integerMask(llvm::Type *Type, uint64_t &State,
                                   bool Partition = false) {
  auto *LaneType = llvm::cast<llvm::IntegerType>(Type->getScalarType());
  auto NextLane = [&] {
    unsigned Width = LaneType->getBitWidth();
    auto Mask = nonzeroMask(Width, State);
    if (Partition && Mask.isAllOnes())
      Mask.clearBit(nextRandom(State) % Width);
    return llvm::ConstantInt::get(LaneType, Mask);
  };
  if (auto *Vector = llvm::dyn_cast<llvm::FixedVectorType>(Type)) {
    llvm::SmallVector<llvm::Constant *, 16> Lanes;
    for (unsigned Lane = 0; Lane < Vector->getNumElements(); ++Lane)
      Lanes.push_back(NextLane());
    return llvm::ConstantVector::get(Lanes);
  }
  return NextLane();
}

static llvm::Value *maskedChoice(llvm::IRBuilder<> &Builder,
                                 llvm::Value *Condition, llvm::Value *TrueValue,
                                 llvm::Value *FalseValue, uint64_t &State,
                                 llvm::StringRef Name) {
  auto *Type = TrueValue->getType();
  if (nextRandom(State) & 1) {
    Condition = Builder.CreateNot(Condition, Name + ".inverted");
    std::swap(TrueValue, FalseValue);
  }
  auto *Mask = Builder.CreateSExt(Condition, Condition->getType()->isVectorTy()
                                                ? Type
                                                : Type->getScalarType(),
                                   Name + ".condition");
  if (Type->isVectorTy() && !Condition->getType()->isVectorTy())
    Mask = Builder.CreateVectorSplat(llvm::cast<llvm::FixedVectorType>(Type)->getNumElements(),
                                     Mask, Name + ".splat");
  auto *Key = integerMask(Type, State);
  auto *Delta = Type->getScalarSizeInBits() >= 4 && (nextRandom(State) & 1)
      ? integerMask(Type, State)
      : nullptr;
  auto *EncodedTrue = Delta
      ? Builder.CreateAdd(TrueValue, Builder.CreateAdd(Key, Delta), Name + ".encoded.true")
      : Builder.CreateXor(TrueValue, Key);
  auto *EncodedFalse = Delta
      ? Builder.CreateAdd(FalseValue, Key, Name + ".encoded.false")
      : Builder.CreateXor(FalseValue, Key);
  auto *Left = Builder.CreateAnd(EncodedTrue, Mask, Name + ".true");
  auto *Right = Builder.CreateAnd(EncodedFalse, Builder.CreateNot(Mask), Name + ".false");
  // The two arms occupy disjoint bits. Addition and OR each recover the
  // chosen encoded value with no carry.
  auto *Masked = (nextRandom(State) & 1) ? Builder.CreateAdd(Left, Right)
                                        : Builder.CreateOr(Left, Right);
  if (Delta) {
    // The mask is all ones or all zeros in each lane. Subtract the offset
    // applied to the chosen arm, using modular arithmetic on its bits.
    auto *Offset = Builder.CreateAdd(Key, Builder.CreateAnd(Mask, Delta), Name + ".offset");
    return Builder.CreateSub(Masked, Offset, Name + ".value");
  }
  return Builder.CreateXor(Masked, Key, Name + ".value");
}

static void maskSelect(llvm::SelectInst &Select, uint64_t &State) {
  llvm::IRBuilder<> Builder(&Select);
  Builder.SetCurrentDebugLocation(Select.getDebugLoc());
  auto *Type = Select.getType();
  auto *Bits = selectBitType(Type);
  // Operate on the full representation so NaN payloads and signed zero keep
  // the exact bits of the chosen arm.
  auto *Left = Builder.CreateBitCast(Select.getTrueValue(), Bits);
  auto *Right = Builder.CreateBitCast(Select.getFalseValue(), Bits);
  auto *Choice = maskedChoice(Builder, Select.getCondition(), Left, Right, State, "native.select");
  Select.replaceAllUsesWith(Builder.CreateBitCast(Choice, Type));
  Select.eraseFromParent();
}

bool rewriteSelects(llvm::Function &Function, const TransformOptions &Config,
                    RewriteStatistics &Statistics) {
  return rewriteValueSites<llvm::SelectInst>(Function, Config, Statistics,
                                              checkSelect, maskSelect);
}

static ValueSite checkSwitch(const llvm::SwitchInst &Switch) {
  if (!hasSupportedWidth(Switch.getCondition()->getType()))
    return ValueSite::UnsupportedType;
  if (Switch.getNumCases() > 64)
    return ValueSite::SiteSize;
  if (Switch.getNumCases() == 0 ||
      llvm::isa<llvm::Constant>(Switch.getCondition()) ||
      Switch.getMetadata(DispatchMarker))
    return ValueSite::Guard;
  return ValueSite::Eligible;
}

static void encodeSwitch(llvm::SwitchInst &Switch, uint64_t &State) {
  llvm::IRBuilder<> Builder(&Switch);
  Builder.SetCurrentDebugLocation(Switch.getDebugLoc());
  auto *Type = llvm::cast<llvm::IntegerType>(Switch.getCondition()->getType());
  unsigned Width = Type->getBitWidth();
  auto Factor = encodingFactor(Width, State);
  auto OutputMask = nonzeroMask(Width, State);
  // A contiguous low mask and a 12-bit offset fit scalar immediates on
  // AArch64 and x86-64 without extra constant materialization.
  unsigned MaskLimit = std::min(Width - 1, 31U);
  unsigned MaskStart = nextRandom(State) % MaskLimit;
  unsigned MaskEnd = MaskStart + 1 + nextRandom(State) % (MaskLimit - MaskStart);
  auto InputMask = llvm::APInt::getBitsSet(Width, MaskStart, MaskEnd);
  auto Offset = llvm::APInt(64, (nextRandom(State) & UINT64_C(0xfff)) | 1).zextOrTrunc(Width);
  // Both XORs, odd multiplication, and modular addition are bijections.
  // Keep one use of the original selector and propagate poison to the switch.
  auto *Shifted = Builder.CreateAdd(Switch.getCondition(), Builder.getInt(Offset),
                                     "native.switch.offset");
  auto *Mixed = Builder.CreateXor(Shifted, Builder.getInt(InputMask),
                                   "native.switch.input");
  auto *Scaled = Builder.CreateMul(Mixed, Builder.getInt(Factor), "native.switch.scaled");
  Switch.setCondition(Builder.CreateXor(Scaled, Builder.getInt(OutputMask),
                                        "native.switch.selector"));
  // Keep case order, destinations and profile weights. In particular,
  // all parallel and loop edges still carry the same PHI operands.
  for (auto Case : Switch.cases()) {
    auto MixedCase = (Case.getCaseValue()->getValue() + Offset) ^ InputMask;
    Case.setValue(Builder.getInt((MixedCase * Factor) ^ OutputMask));
  }
}

bool rewriteSwitches(llvm::Function &Function, const TransformOptions &Config,
                     RewriteStatistics &Statistics) {
  return rewriteValueSites<llvm::SwitchInst>(Function, Config, Statistics,
                                              checkSwitch, encodeSwitch);
}

constexpr llvm::StringLiteral CtpopMarker = "nativeobfuscator.ctpop";

constexpr llvm::StringLiteral ZeroCountMarker = "nativeobfuscator.zero-count";

static bool isZeroCount(llvm::Intrinsic::ID ID) {
  return ID == llvm::Intrinsic::ctlz || ID == llvm::Intrinsic::cttz;
}

static ValueSite checkIntrinsic(const llvm::IntrinsicInst &Call) {
  auto ID = Call.getIntrinsicID();
  if (!llvm::isa<llvm::MinMaxIntrinsic>(Call) && ID != llvm::Intrinsic::fshl &&
      ID != llvm::Intrinsic::fshr && ID != llvm::Intrinsic::ctpop &&
      ID != llvm::Intrinsic::abs && !isZeroCount(ID))
    return ValueSite::Ignored;
  if (!hasSupportedIntegerShape(Call.getType()))
    return ValueSite::UnsupportedType;
  if ((ID == llvm::Intrinsic::ctpop && Call.getMetadata(CtpopMarker)) ||
      (isZeroCount(ID) && Call.getMetadata(ZeroCountMarker)))
    return ValueSite::Guard;
  // Only replace the canonical intrinsic call. Additional attributes,
  // metadata and operand bundles can impose call-specific semantics.
  auto *Callee = Call.getCalledFunction();
  if (Call.isMustTailCall() || Call.hasOperandBundles() ||
      Call.hasMetadataOtherThanDebugLoc() || !Call.getAttributes().isEmpty() ||
      Call.getCallingConv() != llvm::CallingConv::C ||
      Callee->getCallingConv() != llvm::CallingConv::C ||
      Callee->getAttributes() != llvm::Intrinsic::getAttributes(
          Call.getContext(), ID, Callee->getFunctionType()))
    return ValueSite::Flags;
  for (const auto &Argument : Call.args())
    if (!llvm::isGuaranteedNotToBeUndefOrPoison(Argument))
      return ValueSite::Undefined;
  if ((ID == llvm::Intrinsic::abs || isZeroCount(ID)) &&
      !llvm::isa<llvm::ConstantInt>(Call.getArgOperand(1)))
    return ValueSite::Guard;
  return ValueSite::Eligible;
}

static llvm::Value *maskedFunnel(llvm::IRBuilder<> &Builder,
                                 llvm::IntrinsicInst &Call, uint64_t &State) {
  bool ShiftLeft = Call.getIntrinsicID() == llvm::Intrinsic::fshl;
  auto *Type = Call.getType();
  unsigned Width = Type->getScalarSizeInBits();
  auto *LastBit = llvm::ConstantInt::get(Type, Width - 1);
  auto *Count = Call.getArgOperand(2);
  auto *Shift = llvm::isPowerOf2_32(Width)
      ? Builder.CreateAnd(Count, LastBit, "native.intrinsic.count")
      : Builder.CreateURem(Count, llvm::ConstantInt::get(Type, Width),
                            "native.intrinsic.count");
  auto *Remaining = Builder.CreateSub(LastBit, Shift, "native.intrinsic.remaining");
  auto *One = llvm::ConstantInt::get(Type, 1);
  bool Add = nextRandom(State) & 1;
  auto Funnel = [&](llvm::Value *High, llvm::Value *Low) {
    // Move one bit before shifting the remaining W-1-count bits. At zero,
    // the contribution crossing the word boundary vanishes without a shift
    // whose count equals the bit width. The pieces cannot share set bits.
    auto *Left = ShiftLeft ? Builder.CreateShl(High, Shift)
        : Builder.CreateShl(Builder.CreateShl(High, One), Remaining);
    auto *Right = ShiftLeft ? Builder.CreateLShr(Builder.CreateLShr(Low, One), Remaining)
        : Builder.CreateLShr(Low, Shift);
    return Add ? Builder.CreateAdd(Left, Right) : Builder.CreateOr(Left, Right);
  };
  auto *HighKey = integerMask(Type, State);
  auto *LowKey = llvm::ConstantExpr::getXor(HighKey, integerMask(Type, State));
  auto *High = Builder.CreateXor(Call.getArgOperand(0), HighKey, "native.intrinsic.high");
  auto *Low = Builder.CreateXor(Call.getArgOperand(1), LowKey, "native.intrinsic.low");
  auto *Encoded = Funnel(High, Low);
  // Each lane has distinct keys. The funnel distributes XOR over its two
  // disjoint bit ranges, so the correction uses the same keys and count.
  auto *Correction = Funnel(HighKey, LowKey);
  return Builder.CreateXor(Encoded, Correction, "native.intrinsic.funnel");
}

static llvm::Value *partitionCtpop(llvm::IRBuilder<> &Builder,
                                  llvm::IntrinsicInst &Call, uint64_t &State) {
  auto *Mask = integerMask(Call.getType(), State, /*Partition=*/true);
  auto *Input = Call.getArgOperand(0);
  auto *Left = Builder.CreateAnd(Input, Mask, "native.intrinsic.ctpop.left");
  auto *Right = Builder.CreateAnd(Input, Builder.CreateNot(Mask),
                                 "native.intrinsic.ctpop.right");
  auto *Callee = Call.getCalledFunction();
  auto *LeftCount = Builder.CreateCall(Callee, {Left});
  auto *RightCount = Builder.CreateCall(Callee, {Right});
  auto *Marker = llvm::MDNode::get(Call.getContext(), {});
  LeftCount->setMetadata(CtpopMarker, Marker);
  RightCount->setMetadata(CtpopMarker, Marker);
  // Every bit contributes to exactly one count, and their sum fits each lane.
  return Builder.CreateAdd(LeftCount, RightCount, "native.intrinsic.ctpop");
}

static llvm::Value *shiftZeroCount(llvm::IRBuilder<> &Builder,
                                   llvm::IntrinsicInst &Call, uint64_t &State) {
  auto *Type = Call.getType();
  auto *LaneType = llvm::cast<llvm::IntegerType>(Type->getScalarType());
  unsigned Width = LaneType->getBitWidth();
  auto NextShift = [&] {
    return llvm::ConstantInt::get(LaneType, 1 + nextRandom(State) % (Width - 1));
  };
  llvm::Constant *Shift;
  if (auto *Vector = llvm::dyn_cast<llvm::FixedVectorType>(Type)) {
    llvm::SmallVector<llvm::Constant *, 16> Lanes;
    for (unsigned Lane = 0; Lane < Vector->getNumElements(); ++Lane)
      Lanes.push_back(NextShift());
    Shift = llvm::ConstantVector::get(Lanes);
  } else {
    Shift = NextShift();
  }

  // A nonzero shifted lane has exactly Shift more leading or trailing zeros.
  // Otherwise count the original lane, including zero with its original flag.
  auto *Input = Call.getArgOperand(0);
  auto *Shifted = Call.getIntrinsicID() == llvm::Intrinsic::ctlz
      ? Builder.CreateLShr(Input, Shift, "native.intrinsic.zero.shifted")
      : Builder.CreateShl(Input, Shift, "native.intrinsic.zero.shifted");
  auto *Zero = llvm::Constant::getNullValue(Type);
  auto *Survived = Builder.CreateICmpNE(Shifted, Zero, "native.intrinsic.zero.survived");
  auto *CountInput = Builder.CreateSelect(Survived, Shifted, Input,
                                          "native.intrinsic.zero.input");
  auto *Count = Builder.CreateCall(Call.getCalledFunction(),
                                   {CountInput, Call.getArgOperand(1)});
  Count->setMetadata(ZeroCountMarker, llvm::MDNode::get(Call.getContext(), {}));
  auto *Offset = Builder.CreateSelect(Survived, Shift, Zero, "native.intrinsic.zero.offset");
  return Builder.CreateSub(Count, Offset, "native.intrinsic.zero.count");
}

static llvm::Value *maskedAbs(llvm::IRBuilder<> &Builder,
                              llvm::IntrinsicInst &Call, uint64_t &State) {
  auto *Input = Call.getArgOperand(0);
  auto *Zero = llvm::Constant::getNullValue(Input->getType());
  auto *Negative = Builder.CreateICmpSLT(Input, Zero, "native.intrinsic.abs.negative");
  bool MinIsPoison = llvm::cast<llvm::ConstantInt>(Call.getArgOperand(1))->isOne();
  // Negating the signed minimum is the only overflow. That lane chooses
  // the negated value, so the poison flag maps directly to nsw.
  auto *Negated = MinIsPoison
      ? Builder.Insert(llvm::BinaryOperator::CreateNSWSub(Zero, Input), "native.intrinsic.abs.negated")
      : Builder.CreateNeg(Input, "native.intrinsic.abs.negated");
  return maskedChoice(Builder, Negative, Negated, Input, State, "native.intrinsic.abs");
}

static void replaceIntrinsic(llvm::IntrinsicInst &Call, uint64_t &State) {
  llvm::IRBuilder<> Builder(&Call);
  Builder.SetCurrentDebugLocation(Call.getDebugLoc());
  llvm::Value *Result;
  if (auto *MinMax = llvm::dyn_cast<llvm::MinMaxIntrinsic>(&Call)) {
    auto *Left = MinMax->getLHS();
    auto *Right = MinMax->getRHS();
    auto *Condition = Builder.CreateICmp(MinMax->getPredicate(), Left, Right,
                                          "native.intrinsic.compare");
    Result = maskedChoice(Builder, Condition, Left, Right, State, "native.intrinsic.minmax");
  } else if (Call.getIntrinsicID() == llvm::Intrinsic::ctpop) {
    Result = partitionCtpop(Builder, Call, State);
  } else if (isZeroCount(Call.getIntrinsicID())) {
    Result = shiftZeroCount(Builder, Call, State);
  } else if (Call.getIntrinsicID() == llvm::Intrinsic::abs) {
    Result = maskedAbs(Builder, Call, State);
  } else {
    Result = maskedFunnel(Builder, Call, State);
  }
  Call.replaceAllUsesWith(Result);
  Call.eraseFromParent();
}

bool rewriteIntrinsics(llvm::Function &Function, const TransformOptions &Config,
                       RewriteStatistics &Statistics) {
  return rewriteValueSites<llvm::IntrinsicInst>(Function, Config, Statistics,
                                                 checkIntrinsic, replaceIntrinsic);
}

} // namespace nativeobfuscator
