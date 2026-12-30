package securevault.consola.utilidades;

import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 *
 * @author basa2
 */
public class SecurityUtil {

    public static String generarFirmaHMAC(String datos, String llaveSecreta) {
        try {
            Mac sha256Hmac = Mac.getInstance("HmacSHA256");
            SecretKeySpec secretKey = new SecretKeySpec(
                    llaveSecreta.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
            sha256Hmac.init(secretKey);
            byte[] hash = sha256Hmac.doFinal(datos.getBytes(StandardCharsets.UTF_8));
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) {
                    hexString.append('0');
                }
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (Exception e) {
            throw new RuntimeException("Error criptografico al generar firma HMAC.", e);
        }
    }

    public static String obtenerPSKDesdeEntorno(String nombreVariable) {
        String psk = System.getenv(nombreVariable);
        if (psk == null || psk.trim().isEmpty()) {
            throw new IllegalStateException(
                    "La variable de entorno requerida '" + nombreVariable + "' no esta configurada.");
        }
        return psk;
    }
}
