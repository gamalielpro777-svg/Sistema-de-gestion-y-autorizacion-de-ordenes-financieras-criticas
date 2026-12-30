package securevault.consola.red;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import securevault.consola.seguridad.FirewallRateLimit;
import securevault.consola.seguridad.LectorTramaSegura;

/**
 * Reverse Proxy TCP concurrente que recibe conexiones del cliente JavaFX y las
 * delega al pool de trabajadores perimetrales.
 *
 * @author basa2
 */
public class ServidorProxy {

    private final int puertoProxy;
    private final ExecutorService poolHilos;
    private final FirewallRateLimit firewallRateLimit;
    private final LectorTramaSegura lectorTrama;
    private final ClienteCoreSocket clienteCore;
    private final String accessKeyId;
    private final String psk;
    private final int timeoutMs;

    private volatile boolean ejecutando;
    private volatile ServerSocket serverSocketActivo;

    public ServidorProxy(int puertoProxy, int hilosPool, FirewallRateLimit firewallRateLimit,
            LectorTramaSegura lectorTrama, ClienteCoreSocket clienteCore,
            String accessKeyId, String psk, int timeoutMs) {
        if (puertoProxy < 0 || puertoProxy > 65535) {
            throw new IllegalArgumentException("Puerto del proxy invalido.");
        }
        if (hilosPool < 1) {
            throw new IllegalArgumentException("El pool de hilos debe ser al menos 1.");
        }
        this.puertoProxy = puertoProxy;
        this.poolHilos = Executors.newFixedThreadPool(hilosPool);
        this.firewallRateLimit = firewallRateLimit;
        this.lectorTrama = lectorTrama;
        this.clienteCore = clienteCore;
        this.accessKeyId = accessKeyId;
        this.psk = psk;
        this.timeoutMs = timeoutMs;
    }

    public void iniciar() throws IOException {
        ejecutando = true;
        try (ServerSocket serverSocket = new ServerSocket(puertoProxy)) {
            this.serverSocketActivo = serverSocket;
            System.out.println("[PROXY] SecureVault Proxy/Firewall escuchando en puerto "
                    + serverSocket.getLocalPort());

            while (ejecutando) {
                try {
                    Socket socketCliente = serverSocket.accept();
                    ManejadorCliente manejador = new ManejadorCliente(
                            socketCliente, firewallRateLimit, lectorTrama, clienteCore,
                            accessKeyId, psk, timeoutMs);
                    try {
                        poolHilos.submit(manejador);
                    } catch (RejectedExecutionException e) {
                        System.err.println("[PROXY] Pool saturado, cerrando conexion entrante.");
                        cerrarSilencioso(socketCliente);
                    }
                } catch (SocketException e) {
                    if (ejecutando) {
                        System.err.println("[PROXY] Error en socket de escucha: " + e.getMessage());
                    }
                }
            }
        } finally {
            ejecutando = false;
            poolHilos.shutdown();
        }
    }

    public void detener() {
        ejecutando = false;
        ServerSocket ss = this.serverSocketActivo;
        if (ss != null && !ss.isClosed()) {
            try {
                ss.close();
            } catch (IOException e) {
                // Cierre controlado
            }
        }
        poolHilos.shutdown();
    }

    public int getPuertoLocal() {
        ServerSocket ss = this.serverSocketActivo;
        return ss != null ? ss.getLocalPort() : puertoProxy;
    }

    private void cerrarSilencioso(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException e) {
                // Ignorar error al cerrar socket rechazado
            }
        }
    }
}
