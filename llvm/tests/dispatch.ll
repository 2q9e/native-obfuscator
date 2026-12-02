define i32 @method_switch_dense(i32 noundef %value) {
entry:
  %common = xor i32 %value, 23
  switch i32 %value, label %shared [
    i32 0, label %shared
    i32 1, label %other
    i32 2, label %join
    i32 3, label %other
  ]
other:
  %alternate = add i32 %value, 91
  br label %shared
shared:
  %result = phi i32 [ %common, %entry ], [ %common, %entry ], [ %alternate, %other ]
  br label %join
join:
  %selected = phi i32 [ -17, %entry ], [ %result, %shared ]
  ret i32 %selected
}

define i32 @method_switch_sparse(i64 noundef %value) noinline nounwind willreturn memory(none) {
entry:
  switch i64 %value, label %otherwise [
    i64 -9223372036854775808, label %minimum
    i64 17, label %middle
    i64 9223372036854775807, label %maximum
  ]
minimum:
  ret i32 -15
middle:
  ret i32 29
maximum:
  ret i32 -41
otherwise:
  ret i32 73
}

define i32 @method_switch_caller(i32 noundef %value) memory(none) {
  %result = call i32 @method_switch_dense(i32 %value) memory(none)
  ret i32 %result
}
