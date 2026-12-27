import javax.swing.*;
import java.awt.*;
import java.awt.event.*;

/**
 * Swing front end for {@link SnakeLogic}. Run with no arguments for the playable window, or
 * {@code sim <seed> <ticks>} for a deterministic headless run that prints the final score and a
 * state checksum — the hook used to confirm a protected build behaves identically to the original.
 */
public final class SnakeGame extends JPanel implements ActionListener, KeyListener {
    private static final int CELL = 22;
    private final SnakeLogic logic = new SnakeLogic();
    private final Timer timer = new Timer(90, this);
    private int pendingDir = 1;

    private SnakeGame() {
        setPreferredSize(new Dimension(SnakeLogic.W * CELL, SnakeLogic.H * CELL + 28));
        setBackground(new Color(18, 18, 24));
        setFocusable(true);
        addKeyListener(this);
        logic.reset(System.nanoTime());
        timer.start();
    }

    @Override
    public void actionPerformed(ActionEvent e) {
        if (logic.alive) logic.step(pendingDir);
        repaint();
    }

    @Override
    protected void paintComponent(Graphics g0) {
        super.paintComponent(g0);
        Graphics2D g = (Graphics2D) g0;
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setColor(new Color(220, 70, 70));
        g.fillRoundRect(logic.foodX * CELL + 3, logic.foodY * CELL + 3, CELL - 6, CELL - 6, 6, 6);
        for (int i = 0; i < logic.length; i++) {
            g.setColor(i == 0 ? new Color(120, 240, 140) : new Color(70, 180, 110));
            g.fillRoundRect(logic.bodyX[i] * CELL + 1, logic.bodyY[i] * CELL + 1, CELL - 2, CELL - 2, 6, 6);
        }
        g.setColor(Color.WHITE);
        g.setFont(new Font("SansSerif", Font.BOLD, 14));
        g.drawString("Score: " + logic.score, 8, SnakeLogic.H * CELL + 20);
        if (!logic.alive) {
            g.setColor(new Color(255, 230, 120));
            g.drawString("Game over - press SPACE", SnakeLogic.W * CELL - 190, SnakeLogic.H * CELL + 20);
        }
    }

    @Override
    public void keyPressed(KeyEvent e) {
        switch (e.getKeyCode()) {
            case KeyEvent.VK_UP, KeyEvent.VK_W -> pendingDir = 0;
            case KeyEvent.VK_RIGHT, KeyEvent.VK_D -> pendingDir = 1;
            case KeyEvent.VK_DOWN, KeyEvent.VK_S -> pendingDir = 2;
            case KeyEvent.VK_LEFT, KeyEvent.VK_A -> pendingDir = 3;
            case KeyEvent.VK_SPACE -> {
                if (!logic.alive) {
                    logic.reset(System.nanoTime());
                    pendingDir = 1;
                }
            }
            default -> { }
        }
    }

    @Override
    public void keyReleased(KeyEvent e) { }

    @Override
    public void keyTyped(KeyEvent e) { }

    public static void main(String[] args) {
        if (args.length >= 1 && args[0].equals("sim")) {
            long seed = args.length >= 2 ? Long.parseLong(args[1]) : 42L;
            int ticks = args.length >= 3 ? Integer.parseInt(args[2]) : 4000;
            SnakeLogic g = new SnakeLogic();
            int sum = g.run(seed, ticks);
            System.out.println("seed=" + seed + " ticks=" + ticks
                + " score=" + g.score + " len=" + g.length + " steps=" + g.steps
                + " alive=" + g.alive + " checksum=" + Integer.toHexString(sum));
            return;
        }
        SwingUtilities.invokeLater(() -> {
            JFrame frame = new JFrame("Snake");
            frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            SnakeGame panel = new SnakeGame();
            frame.add(panel);
            frame.pack();
            frame.setResizable(false);
            frame.setLocationRelativeTo(null);
            frame.setVisible(true);
            panel.requestFocusInWindow();
        });
    }
}
