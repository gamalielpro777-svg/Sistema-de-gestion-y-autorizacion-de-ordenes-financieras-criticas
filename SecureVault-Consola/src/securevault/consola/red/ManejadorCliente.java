package securevault.consola.red;

import com.google.gson.Gson;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import securevault.consola.modelo.dto.PeticionProxyCore;
import securevault.consola.modelo.dto.RespuestaError;
import securevault.consola.seguridad.FirewallRateLimit;
import securevault.consola.seguridad.LectorTramaSegura;
import securevault.consola.utilidades.SecurityUtil;

/**
 * Atiende una conexion TCP entrante aplicando controles perimetrales (timeout,
 * rate limiting, tamano maximo de trama), firma M2M con HmacSHA256 y reenvio
 * al servidor central.
 *
 * @author basa2
 */
public class ManejadorCliente implements Runnable {

    private final Socket socketCliente;
    private final FirewallRateLimit firewallRateLimit;
    private final LectorTramaSegura lectorTrama;
    private final ClienteCoreSocket clienteCore;
    private final String accessKeyId;
    private final String psk;
    private final int timeoutMs;
    private final Gson gson;

    public ManejadorCliente(Socket socketCliente, FirewallRateLimit firewallRateLimit,
            LectorTramaSegura lectorTrama, ClienteCoreSocket clienteCore,
            String accessKeyId, String psk, int timeoutMs) {
        this.socketCliente = socketCliente;
        this.firewallRateLimit = firewallRateLimit;
        this.lectorTrama = lectorTrama;
        this.clienteCore = clienteCore;
        this.accessKeyId = accessKeyId;
        this.psk = psk;
        this.timeoutMs = timeoutMs;
        this.gson = new Gson();
    }

    @Override
    public void run() {
        String ipCliente = obtenerIpCliente();
        try (Socket socket = this.socketCliente) {
            socket.setSoTimeout(timeoutMs);

            if (!firewallRateLimit.permitirPeticion(ipCliente)) {
                System.out.println("[FIREWALL-RATE] Peticion bloqueada por exceso de tasa desde " + ipCliente);
                enviarError(socket, 429, "Demasiadas peticiones. Intente nuevamente mas tarde.");
                return;
            }

            String payloadCliente = leerPayloadSeguro(socket, ipCliente);
            if (payloadCliente == null) {
                return;
            }
            if (payloadCliente.trim().isEmpty()) {
                System.out.println("[PROXY] Trama vacia o invalida desde " + ipCliente);
                enviarError(socket, 400, "Peticion invalida.");
                return;
            }

            long timestamp = System.currentTimeMillis();
            PeticionProxyCore peticion = new PeticionProxyCore(accessKeyId, timestamp, payloadCliente, null);
            String firma = SecurityUtil.generarFirmaHMAC(peticion.obtenerDatosFirma(), psk);
            peticion.setFirmaCriptografica(firma);

            System.out.println("[M2M-HMAC] Reenviando peticion firmada desde "
                    + ipCliente + " (key: " + accessKeyId + ")");

            try {
                String respuestaCore = clienteCore.reenviarPeticion(peticion);
                enviarLinea(socket, respuestaCore);
            } catch (IOException e) {
                System.err.println("[PROXY-ERROR] No se pudo comunicar con el servidor central.");
                enviarError(socket, 503, "Servicio temporalmente no disponible.");
            }
        } catch (IOException e) {
            System.err.println("[PROXY] Error manejando conexion de " + ipCliente);
        }
    }

    private String leerPayloadSeguro(Socket socket, String ipCliente) throws IOException {
        try {
            String linea = lectorTrama.leerLineaAcotada(socket.getInputStream());
            if (linea == null) {
                System.out.println("[PROXY] Cliente cerro conexion sin enviar datos: " + ipCliente);
            }
            return linea;
        } catch (LectorTramaSegura.TramaExcedidaException e) {
            System.out.println("[FIREWALL-BUFFER] Trama excedida desde " + ipCliente);
            enviarError(socket, 413, "Tamano de peticion excedido.");
            return null;
        } catch (SocketTimeoutException e) {
            System.out.println("[FIREWALL-TIMEOUT] Tiempo de espera agotado para " + ipCliente);
            enviarError(socket, 408, "Tiempo de espera agotado.");
            return null;
        }
    }

    private void enviarError(Socket socket, int codigo, String mensaje) throws IOException {
        enviarLinea(socket, gson.toJson(new RespuestaError(codigo, mensaje)));
    }

    private void enviarLinea(Socket socket, String linea) throws IOException {
        BufferedWriter salida = new BufferedWriter(
                new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));
        salida.write(linea);
        salida.write('\n');
        salida.flush();
    }

    private String obtenerIpCliente() {
        if (socketCliente.getInetAddress() == null) {
            return "desconocida";
        }
        return socketCliente.getInetAddress().getHostAddress();
    }
}
