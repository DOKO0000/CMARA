import sys

def generar_enlace_principal(base_ip_segment):
    """
    Genera el enlace RTSP para la dirección principal/router (host .1)
    de la subred proporcionada.
    """
    
    puerto = "554"
    ruta = "/live"
    # El host principal de la red local, generalmente el router/gateway.
    host_principal = "1" 
    
    # Asegura que el segmento de IP termine en punto
    if not base_ip_segment.endswith('.'):
        base_ip_segment += '.'
    
    ip_completa = base_ip_segment + host_principal
    
    # Formato: rtsp://X.X.X.1:554/live
    enlace = f"rtsp://{ip_completa}:{puerto}{ruta}"
    
    # También generamos el enlace con credenciales admin:admin por si el router es un NVR
    enlace_con_credenciales = f"rtsp://admin:admin@{ip_completa}:{puerto}{ruta}"
    
    return ip_completa, enlace, enlace_con_credenciales

if __name__ == "__main__":
    print("\n--- Generador de Enlace RTSP Principal ---")
    print("El enlace generado apunta al host .1 de la red (usualmente el router o NVR principal).")
    
    # Pedir la base de la IP al usuario
    ip_input = input("Introduce los primeros 3 octetos de la IP de la red (ej: 192.168.1): ")
    
    # Validación de la entrada
    if not ip_input or ip_input.count('.') < 2:
        print("❌ Entrada no válida. Por favor, usa el formato NNN.NNN.NNN (ej: 192.168.1)")
        sys.exit(1)
    
    ip_principal, enlace_simple, enlace_admin = generar_enlace_principal(ip_input)
    
    print("-" * 60)
    print(f"✅ IP Principal (Gateway): {ip_principal}")
    print("\n🔗 Enlaces RTSP a probar en VLC:")
    print("   1. Sin Credenciales: ")
    print(f"      {enlace_simple}")
    print("   2. Con Credenciales por defecto (admin:admin): ")
    print(f"      {enlace_admin}")
    print("-" * 60)