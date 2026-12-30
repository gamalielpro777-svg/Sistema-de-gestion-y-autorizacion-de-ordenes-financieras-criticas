package securevault.consola.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Lee una linea desde un flujo de socket imponiendo un limite estricto de
 * bytes para prevenir agotamiento de memoria (DoS).
 *
 * @author basa2
 */
public class LectorTramaSegura {

    private final int maxBytes;

    public LectorTramaSegura(int maxBytes) {
        if (maxBytes <= 0) {
            throw new IllegalArgumentException("El tamano maximo de trama debe ser mayor a 0.");
        }
        this.maxBytes = maxBytes;
    }

    public String leerLineaAcotada(InputStream input) throws IOException {
        if (input == null) {
            throw new IllegalArgumentException("El flujo de entrada no puede ser nulo.");
        }

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int byteLeido;
        while ((byteLeido = input.read()) != -1) {
            if (byteLeido == '\n') {
                break;
            }
            if (buffer.size() >= maxBytes) {
                throw new TramaExcedidaException(
                        "La trama excede el limite permitido de " + maxBytes + " bytes.");
            }
            buffer.write(byteLeido);
        }

        if (byteLeido == -1 && buffer.size() == 0) {
            return null;
        }

        byte[] datos = buffer.toByteArray();
        int longitud = datos.length;
        if (longitud > 0 && datos[longitud - 1] == '\r') {
            longitud--;
        }
        return new String(datos, 0, longitud, StandardCharsets.UTF_8);
    }

    public static class TramaExcedidaException extends IOException {

        public TramaExcedidaException(String mensaje) {
            super(mensaje);
        }
    }
}
