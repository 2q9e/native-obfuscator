/**
 * Pure integer game logic for Snake. No library calls in the hot leaf methods, so these virtualize
 * cleanly and make strong LLVM-pass candidates. The GUI (SnakeGame) and the headless simulator both
 * drive this class; given a seed the simulation is fully deterministic, which lets a protected build
 * be checked byte-for-byte against the original.
 */
public final class SnakeLogic {
    public static final int W = 24;
    public static final int H = 24;

    // Direction table: 0=up, 1=right, 2=down, 3=left.
    static final int[] DX = {0, 1, 0, -1};
    static final int[] DY = {-1, 0, 1, 0};

    public final int[] bodyX = new int[W * H];
    public final int[] bodyY = new int[W * H];
    public int length;
    public int dirX = 1;
    public int dirY = 0;
    public int foodX;
    public int foodY;
    public int score;
    public boolean alive;
    public long steps;
    int rng;

    /** Reset to the start position with a deterministic PRNG seeded from {@code seed}. */
    public void reset(long seed) {
        rng = (int) (seed ^ (seed >>> 32) ^ 0x9e3779b9L);
        if (rng == 0) rng = 0x1a2b3c4d;
        length = 3;
        for (int i = 0; i < length; i++) {
            bodyX[i] = W / 2 - i;
            bodyY[i] = H / 2;
        }
        dirX = 1;
        dirY = 0;
        score = 0;
        steps = 0;
        alive = true;
        placeFood();
    }

    /** xorshift32 PRNG. A leaf method of pure integer arithmetic. */
    int nextRandom(int bound) {
        int x = rng;
        x ^= x << 13;
        x ^= x >>> 17;
        x ^= x << 5;
        rng = x;
        int r = x & 0x7fffffff;
        return r % bound;
    }

    boolean occupies(int x, int y) {
        for (int i = 0; i < length; i++)
            if (bodyX[i] == x && bodyY[i] == y) return true;
        return false;
    }

    void placeFood() {
        int tries = 0;
        do {
            foodX = nextRandom(W);
            foodY = nextRandom(H);
            tries++;
        } while (occupies(foodX, foodY) && tries < W * H);
    }

    /** Greedy survival policy: head toward the food without reversing or stepping into a wall/body. */
    public int chooseDir() {
        int hx = bodyX[0];
        int hy = bodyY[0];
        int current = 1;
        for (int d = 0; d < 4; d++)
            if (DX[d] == dirX && DY[d] == dirY) current = d;
        int best = -1;
        int bestScore = Integer.MIN_VALUE;
        for (int d = 0; d < 4; d++) {
            int ndx = DX[d];
            int ndy = DY[d];
            if (ndx == -dirX && ndy == -dirY) continue;
            int nx = hx + ndx;
            int ny = hy + ndy;
            if (nx < 0 || nx >= W || ny < 0 || ny >= H) continue;
            if (occupies(nx, ny)) continue;
            int ddx = nx - foodX;
            int ddy = ny - foodY;
            int dist = (ddx < 0 ? -ddx : ddx) + (ddy < 0 ? -ddy : ddy);
            int s = -dist * 4 + (d == current ? 1 : 0);
            if (s > bestScore) {
                bestScore = s;
                best = d;
            }
        }
        return best < 0 ? current : best;
    }

    /** Advance one tick in direction {@code dir}. Returns whether the snake is still alive. */
    public boolean step(int dir) {
        if (!alive) return false;
        int ndx = DX[dir];
        int ndy = DY[dir];
        if (ndx == -dirX && ndy == -dirY) {
            ndx = dirX;
            ndy = dirY;
        }
        dirX = ndx;
        dirY = ndy;
        int nx = bodyX[0] + dirX;
        int ny = bodyY[0] + dirY;
        if (nx < 0 || nx >= W || ny < 0 || ny >= H) {
            alive = false;
            return false;
        }
        boolean grow = nx == foodX && ny == foodY;
        int limit = grow ? length : length - 1;
        for (int i = 0; i < limit; i++)
            if (bodyX[i] == nx && bodyY[i] == ny) {
                alive = false;
                return false;
            }
        if (grow) length++;
        for (int i = length - 1; i > 0; i--) {
            bodyX[i] = bodyX[i - 1];
            bodyY[i] = bodyY[i - 1];
        }
        bodyX[0] = nx;
        bodyY[0] = ny;
        if (grow) {
            score += 10;
            placeFood();
        }
        steps++;
        return true;
    }

    /** FNV-1a over the full game state. Pure arithmetic leaf method. */
    public int checksum() {
        int h = 0x811c9dc5;
        h = (h ^ score) * 0x01000193;
        h = (h ^ length) * 0x01000193;
        h = (h ^ foodX) * 0x01000193;
        h = (h ^ foodY) * 0x01000193;
        for (int i = 0; i < length; i++) {
            h = (h ^ bodyX[i]) * 0x01000193;
            h = (h ^ bodyY[i]) * 0x01000193;
        }
        return h ^ (alive ? 1 : 0);
    }

    /** Deterministic headless run: play the greedy policy for {@code ticks} and return the checksum. */
    public int run(long seed, int ticks) {
        reset(seed);
        int t = 0;
        while (t < ticks && alive) {
            step(chooseDir());
            t++;
        }
        return checksum();
    }
}
