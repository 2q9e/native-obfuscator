define i32 @method_nuw(i32 %x) {
  %r = shl nuw i32 %x, 5
  ret i32 %r
}
define i32 @method_nsw(i32 %x) {
  %r = shl nsw i32 %x, 5
  ret i32 %r
}
define i32 @method_both(i32 %x) {
  %r = shl nuw nsw i32 %x, 5
  ret i32 %r
}
define i64 @method_nuw64(i64 %x) {
  %r = shl nuw i64 %x, 63
  ret i64 %r
}
define i64 @method_nsw64(i64 %x) {
  %r = shl nsw i64 %x, 62
  ret i64 %r
}
define i64 @method_vector(i64 %x) {
  %v = bitcast i64 %x to <4 x i16>
  %r = shl nuw nsw <4 x i16> %v, <i16 0, i16 3, i16 15, i16 4>
  %out = bitcast <4 x i16> %r to i64
  ret i64 %out
}
