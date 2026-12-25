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
        o.append(FlowFixture.doubleStats(null)).append(',');
        o.append(FlowFixture.doubleStats(new double[]{})).append(',');
        o.append(FlowFixture.doubleStats(new double[]{1.5, -3.0, 7.25, 2.0})).append(',');
        for (int n = 0; n <= 6; n++) o.append(FlowFixture.floatScale(n)).append(',');
        for (int k = 0; k <= 10; k++) o.append(FlowFixture.arrayFill(k)).append(',');
        o.append(FlowFixture.withTry(4)).append(',').append(FlowFixture.withTry(0)).append(',');
        o.append(FlowFixture.withSwitch(1)).append(FlowFixture.withSwitch(5)).append(FlowFixture.withSwitch(9));
        System.out.println(o);
    }
}
