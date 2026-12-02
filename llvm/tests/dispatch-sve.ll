target triple = "aarch64-unknown-linux-gnu"

%heterogeneous = type { <vscale x 4 x i32>, i32 }
%homogeneous = type { <vscale x 4 x i32>, <vscale x 4 x i32> }

; The PHI itself needs a stack slot even though its operands are constants.
define i32 @method_unsized_phi(i1 noundef %which) {
entry:
  br i1 %which, label %wide, label %join
wide:
  br label %join
join:
  %merged = phi %heterogeneous [ zeroinitializer, %entry ], [ { <vscale x 4 x i32> zeroinitializer, i32 7 }, %wide ]
  %result = extractvalue %heterogeneous %merged, 1
  ret i32 %result
}

; The original entry definition dominates its use before routing the edges.
define <vscale x 4 x i32> @method_unsized_cross_block(i1 noundef %which, <vscale x 4 x i32> %v) {
entry:
  %aggregate = insertvalue %heterogeneous zeroinitializer, <vscale x 4 x i32> %v, 0
  br i1 %which, label %wide, label %other
wide:
  %result = extractvalue %heterogeneous %aggregate, 0
  ret <vscale x 4 x i32> %result
other:
  ret <vscale x 4 x i32> zeroinitializer
}

; Keeping all uses in the defining block requires no stack slot.
define <vscale x 4 x i32> @method_unsized_local(i1 noundef %which, <vscale x 4 x i32> %v) {
entry:
  %aggregate = insertvalue %heterogeneous zeroinitializer, <vscale x 4 x i32> %v, 0
  %result = extractvalue %heterogeneous %aggregate, 0
  br i1 %which, label %wide, label %other
wide:
  ret <vscale x 4 x i32> %result
other:
  ret <vscale x 4 x i32> zeroinitializer
}

; A homogeneous scalable aggregate has a size and can be spilled.
define <vscale x 4 x i32> @method_sized_phi(i1 noundef %which, <vscale x 4 x i32> %v) {
entry:
  br i1 %which, label %wide, label %other
wide:
  %aggregate = insertvalue %homogeneous zeroinitializer, <vscale x 4 x i32> %v, 0
  br label %join
other:
  br label %join
join:
  %merged = phi %homogeneous [ %aggregate, %wide ], [ zeroinitializer, %other ]
  %result = extractvalue %homogeneous %merged, 0
  ret <vscale x 4 x i32> %result
}
