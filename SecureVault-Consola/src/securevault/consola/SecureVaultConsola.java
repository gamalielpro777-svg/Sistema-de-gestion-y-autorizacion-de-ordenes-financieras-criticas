package securevault.consola;

import java.io.IOException;
import securevault.consola.modelo.ConfigReader;
import securevault.consola.red.ClienteCoreSocket;
import securevault.consola.red.ServidorProxy;
import securevault.consola.seguridad.FirewallRateLimit;
import securevault.consola.seguridad.LectorTramaSegura;
import securevault.consola.utilidades.SecurityUtil;

/**
 * Punto de entrada del Proxy / Firewall de Aplicacion SecureVault-Consola.
 *
 * @author basa2
 */
public class SecureVaultConsola {

    /**
     * @param args the command line arguments
     */
    public static void main(String[] args) {
        int puertoProxy = ConfigReader.getIntProperty("proxy.puerto", 5000);
        String accessKeyId = ConfigReader.getProperty("proxy.accessKeyId");
        String pskEnvVar = ConfigReader.getProperty("proxy.pskEnvVar");

        String coreIp = ConfigReader.getProperty("core.ip");
        int corePuerto = ConfigReader.getIntProperty("core.puerto", 6000);

        int maxBytes = ConfigReader.getIntProperty("firewall.maxBytes", 65536);
        int maxPeticionesPorSegundo = ConfigReader.getIntProperty("firewall.maxPeticionesPorSegundo", 10);
        int timeoutMs = ConfigReader.getIntProperty("firewall.timeoutMs", 10000);
        int hilosPool = ConfigReader.getIntProperty("firewall.hilosPool", 20);

        final String psk;
        try {
            if (accessKeyId == null || accessKeyId.trim().isEmpty()) {
                throw new IllegalStateException("Falta configurar 'proxy.accessKeyId' en proxy.properties.");
            }
            if (pskEnvVar == null || pskEnvVar.trim().isEmpty()) {
                throw new IllegalStateException("Falta configurar 'proxy.pskEnvVar' en proxy.properties.");
            }
            psk = SecurityUtil.obtenerPSKDesdeEntorno(pskEnvVar.trim());
        } catch (IllegalStateException e) {
            System.err.println("[PROXY-FATAL] " + e.getMessage());
            System.exit(1);
            return;
        }

        FirewallRateLimit firewallRateLimit = new FirewallRateLimit(maxPeticionesPorSegundo);
        LectorTramaSegura lectorTrama = new LectorTramaSegura(maxBytes);
        ClienteCoreSocket clienteCore = new ClienteCoreSocket(coreIp, corePuerto, timeoutMs, lectorTrama);
        final ServidorProxy servidorProxy = new ServidorProxy(
                puertoProxy, hilosPool, firewallRateLimit, lectorTrama, clienteCore,
                accessKeyId.trim(), psk, timeoutMs);

        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                System.out.println("[PROXY] Deteniendo SecureVault Proxy/Firewall...");
                servidorProxy.detener();
            }
        }));

        try {
            servidorProxy.iniciar();
        } catch (IOException e) {
            System.err.println("[PROXY-FATAL] No se pudo iniciar el servidor proxy: " + e.getMessage());
            System.exit(1);
        }
    }
}
