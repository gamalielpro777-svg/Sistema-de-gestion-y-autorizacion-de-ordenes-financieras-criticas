package securevault.consola.modelo.dto;

/**
 *
 * @author basa2
 */
public class RespuestaError {

    private int codigo;
    private String mensaje;

    public RespuestaError() {
    }

    public RespuestaError(int codigo, String mensaje) {
        this.codigo = codigo;
        this.mensaje = mensaje;
    }

    public int getCodigo() {
        return codigo;
    }

    public void setCodigo(int codigo) {
        this.codigo = codigo;
    }

    public String getMensaje() {
        return mensaje;
    }

    public void setMensaje(String mensaje) {
        this.mensaje = mensaje;
    }
}
