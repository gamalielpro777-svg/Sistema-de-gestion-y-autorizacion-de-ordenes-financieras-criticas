package securevault.consola.seguridad;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Controla el limite de peticiones por segundo por direccion IP para mitigar
 * ataques de Denegacion de Servicio (DoS).
 *
 * @author basa2
 */
public class FirewallRateLimit {

    private static final long VENTANA_MS = 1000L;
    private static final long EXPIRACION_REGISTRO_MS = 60000L;
    private static final int UMBRAL_LIMPIEZA = 1000;

    private final int maxPeticionesPorSegundo;
    private final ConcurrentHashMap<String, RegistroIP> registros;

    public FirewallRateLimit(int maxPeticionesPorSegundo) {
        if (maxPeticionesPorSegundo < 1) {
            throw new IllegalArgumentException(
                    "El limite de peticiones por segundo debe ser al menos 1.");
        }
        this.maxPeticionesPorSegundo = maxPeticionesPorSegundo;
        this.registros = new ConcurrentHashMap<>();
    }

    public boolean permitirPeticion(String ipCliente) {
        if (ipCliente == null || ipCliente.trim().isEmpty()) {
            return false;
        }

        RegistroIP registro = registros.computeIfAbsent(
                ipCliente, k -> new RegistroIP(System.currentTimeMillis()));

        boolean permitida;
        synchronized (registro) {
            long ahora = System.currentTimeMillis();
            if (ahora - registro.inicioVentanaMs >= VENTANA_MS) {
                registro.inicioVentanaMs = ahora;
                registro.contador = 1;
                permitida = true;
            } else {
                registro.contador++;
                permitida = registro.contador <= maxPeticionesPorSegundo;
            }
        }

        if (registros.size() > UMBRAL_LIMPIEZA) {
            limpiarExpirados(System.currentTimeMillis());
        }

        return permitida;
    }

    private void limpiarExpirados(long ahora) {
        registros.entrySet().removeIf(
                entrada -> (ahora - entrada.getValue().inicioVentanaMs) > EXPIRACION_REGISTRO_MS);
    }

    private static final class RegistroIP {

        private volatile long inicioVentanaMs;
        private int contador;

        private RegistroIP(long inicioVentanaMs) {
            this.inicioVentanaMs = inicioVentanaMs;
            this.contador = 0;
        }
    }
}
