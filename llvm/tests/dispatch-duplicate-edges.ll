define i32 @method_repeated_edge(i32 noundef %value, i32 noundef %pivot, i1 noundef %choice) {
entry:
  %shifted = add i32 %value, 77
  br i1 %choice, label %compare, label %compare
compare:
  %base = phi i32 [ %shifted, %entry ], [ %shifted, %entry ]
  %less = icmp slt i32 %value, %pivot
  br i1 %less, label %exit, label %alternate
alternate:
  %negated = sub i32 0, %base
  br label %exit
exit:
  %result = phi i32 [ %base, %compare ], [ %negated, %alternate ]
  ret i32 %result
}

define i32 @method_no_decision(i32 noundef %value, i1 noundef %choice) {
entry:
  br i1 %choice, label %next, label %next
next:
  switch i32 %value, label %exit [ i32 0, label %exit ]
exit:
  %result = phi i32 [ %value, %next ], [ %value, %next ]
  ret i32 %result
}
