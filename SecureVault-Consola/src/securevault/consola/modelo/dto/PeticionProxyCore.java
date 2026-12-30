package securevault.consola.modelo.dto;

/**
 *
 * @author basa2
 */
public class PeticionProxyCore {

    private String accessKeyId;
    private long timestamp;
    private String payload;
    private String firmaCriptografica;

    public PeticionProxyCore() {
    }

    public PeticionProxyCore(String accessKeyId, long timestamp, String payload, String firmaCriptografica) {
        this.accessKeyId = accessKeyId;
        this.timestamp = timestamp;
        this.payload = payload;
        this.firmaCriptografica = firmaCriptografica;
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public void setAccessKeyId(String accessKeyId) {
        this.accessKeyId = accessKeyId;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(long timestamp) {
        this.timestamp = timestamp;
    }

    public String getPayload() {
        return payload;
    }

    public void setPayload(String payload) {
        this.payload = payload;
    }

    public String getFirmaCriptografica() {
        return firmaCriptografica;
    }

    public void setFirmaCriptografica(String firmaCriptografica) {
        this.firmaCriptografica = firmaCriptografica;
    }

    public String obtenerDatosFirma() {
        return accessKeyId + "|" + timestamp + "|" + payload;
    }
}
