public class FlowRun {
    public static void main(String[] a) {
        StringBuilder o = new StringBuilder();
        for (int n = -2; n <= 12; n++) o.append(FlowFixture.loops(n)).append(',');
        for (int x = -5; x <= 15; x++) o.append(FlowFixture.nested(x, x - 3)).append(',');
        o.append(FlowFixture.dividedShifts(123456789L)).append(',');
        o.append(FlowFixture.dividedShifts(-99L)).append(',');
        o.append(FlowFixture.maxScan(null)).append(',');
        o.append(FlowFixture.maxScan(new int[]{3, 7, 2, 2000, 1})).append(',');
        o.append(FlowFixture.maxScan(new int[]{4, 9, 1})).append(',');
        for (int k = 0; k <= 6; k++) o.append(FlowFixture.concatRefs(k)).append('|');
        o.append(FlowFixture.withTry(4)).append(',').append(FlowFixture.withTry(0)).append(',');
        o.append(FlowFixture.withSwitch(1)).append(FlowFixture.withSwitch(5)).append(FlowFixture.withSwitch(9));
        System.out.println(o);
    }
}
