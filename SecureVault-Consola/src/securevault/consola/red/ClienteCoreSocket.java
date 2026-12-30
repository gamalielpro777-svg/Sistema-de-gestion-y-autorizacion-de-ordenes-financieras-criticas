package securevault.consola.red;

import com.google.gson.Gson;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import securevault.consola.modelo.dto.PeticionProxyCore;
import securevault.consola.seguridad.LectorTramaSegura;

/**
 * Cliente TCP encargado de reenviar las peticiones firmadas hacia
 * SecureVault-Core manteniendo oculta su ubicacion al cliente final.
 *
 * @author basa2
 */
public class ClienteCoreSocket {

    private final String ipCore;
    private final int puertoCore;
    private final int timeoutMs;
    private final LectorTramaSegura lectorRespuesta;
    private final Gson gson;

    public ClienteCoreSocket(String ipCore, int puertoCore, int timeoutMs,
            LectorTramaSegura lectorRespuesta) {
        if (ipCore == null || ipCore.trim().isEmpty()) {
            throw new IllegalArgumentException("La IP del servidor central es obligatoria.");
        }
        if (puertoCore <= 0 || puertoCore > 65535) {
            throw new IllegalArgumentException("Puerto del servidor central invalido.");
        }
        if (timeoutMs <= 0) {
            throw new IllegalArgumentException("El timeout debe ser mayor a 0.");
        }
        if (lectorRespuesta == null) {
            throw new IllegalArgumentException("El lector de respuesta es obligatorio.");
        }
        this.ipCore = ipCore.trim();
        this.puertoCore = puertoCore;
        this.timeoutMs = timeoutMs;
        this.lectorRespuesta = lectorRespuesta;
        this.gson = new Gson();
    }

    public String reenviarPeticion(PeticionProxyCore peticion) throws IOException {
        if (peticion == null) {
            throw new IllegalArgumentException("La peticion hacia el servidor central no puede ser nula.");
        }

        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(ipCore, puertoCore), timeoutMs);
            socket.setSoTimeout(timeoutMs);

            BufferedWriter salida = new BufferedWriter(
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));
            salida.write(gson.toJson(peticion));
            salida.write('\n');
            salida.flush();

            String respuesta = lectorRespuesta.leerLineaAcotada(socket.getInputStream());
            if (respuesta == null || respuesta.trim().isEmpty()) {
                throw new IOException("Respuesta vacia del servidor central.");
            }
            return respuesta;
        }
    }
}
