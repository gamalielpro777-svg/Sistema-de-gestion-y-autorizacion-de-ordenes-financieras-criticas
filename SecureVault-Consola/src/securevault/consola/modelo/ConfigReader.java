package securevault.consola.modelo;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 *
 * @author basa2
 */
public class ConfigReader {

    private static final String ARCHIVO_PROPIEDADES = "proxy.properties";
    private static final Properties properties = new Properties();

    static {
        try (InputStream input = ConfigReader.class.getResourceAsStream(ARCHIVO_PROPIEDADES)) {
            if (input == null) {
                throw new RuntimeException("Error: el archivo " + ARCHIVO_PROPIEDADES + " no se encontro.");
            }
            properties.load(input);
        } catch (IOException e) {
            throw new RuntimeException("Error al cargar " + ARCHIVO_PROPIEDADES, e);
        }
    }

    public static String getProperty(String key) {
        return properties.getProperty(key);
    }

    public static int getIntProperty(String key, int valorPorDefecto) {
        String valor = properties.getProperty(key);
        if (valor == null || valor.trim().isEmpty()) {
            return valorPorDefecto;
        }
        try {
            return Integer.parseInt(valor.trim());
        } catch (NumberFormatException e) {
            return valorPorDefecto;
        }
    }
}
