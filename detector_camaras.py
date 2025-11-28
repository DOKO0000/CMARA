import scapy.all as scapy
import socket
import requests
import time

# --- CONFIGURACIÓN DE PUERTOS Y RUTAS ---
RTSP_PORT = 554
HTTP_PORT = 80
ONVIF_PORT = 8000

# Rutas de streaming comunes (Añade aquí las rutas específicas si conoces la marca de tu cámara)
COMMON_RTSP_PATHS = [
    # Rutas Específicas del Fabricante (Máxima prioridad)
    "/Streaming/Channels/101", # Hikvision (Flujo principal)
    "/cam/realmonitor?channel=1&subtype=0", # Dahua (Flujo principal)
    
    # Rutas Comunes y Genéricas
    "/live", 
    "/live/ch1", 
    "/stream1", 
    "/" # Raíz
]

def get_local_ip_range():
    """Detecta la IP local de la máquina y calcula el rango de la subred (ej: 192.168.1.0/24)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Usa un host temporal para obtener la IP del adaptador de red activo
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        ip_parts = local_ip.split('.')
        network_base = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
        return network_base
    except Exception:
        # Fallback si no se puede conectar o la red es compleja
        return "192.168.1.0/24"

def scan_network(ip_range):
    """
    Escanea la red utilizando ARP (Capa 2).
    REQUIERE Npcap/WinPcap en Windows.
    """
    print(f"--> Escaneando red: {ip_range} (Esto puede tardar unos segundos)...")
    arp_req = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    
    # scapy.srp envía y recibe a nivel de Capa 2 (el método más robusto)
    answered = scapy.srp(broadcast/arp_req, timeout=2, verbose=False)[0]
    
    devices = []
    for element in answered:
        devices.append({"ip": element[1].psrc, "mac": element[1].hwsrc})
    return devices

def get_vendor(mac):
    """Consulta la API pública para obtener el fabricante de la dirección MAC."""
    try:
        url = f"https://api.macvendors.com/{mac}"
        r = requests.get(url, timeout=0.8)
        if r.status_code == 200: return r.text.strip()
    except Exception:
        return "Desconocido"
    return "Desconocido"

def check_port(ip, port):
    """Verifica si un puerto específico está abierto."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    result = sock.connect_ex((ip, port))
    sock.close()
    return result == 0

def generate_access_links(ip):
    """Genera las URLs RTSP con las rutas y credenciales por defecto más comunes."""
    links = []
    
    # 1. PRIORIDAD: Enlace con credenciales por defecto admin:admin y el path /live
    links.append(f"rtsp://admin:admin@{ip}:{RTSP_PORT}/live")
    
    # 2. Generamos combinaciones con las demás rutas comunes:
    for path in COMMON_RTSP_PATHS:
        # Opción A: Con credenciales admin:admin
        links.append(f"rtsp://admin:admin@{ip}:{RTSP_PORT}{path}")
        
        # Opción B: Sin credenciales (cámaras muy inseguras)
        links.append(f"rtsp://{ip}:{RTSP_PORT}{path}")

    # Eliminamos duplicados
    return list(set(links))[:6] # Retornamos solo los 6 más probables

def main():
    print("--- 📷 DETECTOR Y ACCESO A CÁMARAS IP (AUDITORÍA DE RED) ---")
    
    target_ip = get_local_ip_range()
    print(f"--> Tu rango de red detectado es: {target_ip}")
    
    try:
        devices = scan_network(target_ip)
    except RuntimeError as e:
        print("\n❌ ERROR CRÍTICO DE LIBRERÍA ❌")
        print("El escaneo de red falló porque falta el driver de bajo nivel (WinPcap/Npcap).")
        print("Por favor, instala Npcap y asegúrate de marcar 'Install Npcap in WinPcap API-compatible Mode'.")
        print(f"Error detallado: {e}")
        return

    found_cameras = False
    
    print(f"\n{'IP':<15} {'MAC':<20} {'FABRICANTE':<20} {'ESTADO'}")
    print("-" * 85)
    
    for dev in devices:
        is_camera = False
        vendor = get_vendor(dev['mac'])
        
        # Detección por puerto RTSP
        if check_port(dev['ip'], RTSP_PORT):
            is_camera = True
            status = "¡CÁMARA DETECTADA! (Puerto 554 Abierto)"
        else:
            status = "Dispositivo"
            # Detección por nombre de fabricante
            keywords = ["camera", "axis", "dahua", "hikvision", "reolink", "amcrest"]
            if any(k in vendor.lower() for k in keywords):
                status = "POSIBLE CÁMARA (Por Fabricante)"
                is_camera = True

        print(f"{dev['ip']:<15} {dev['mac']:<20} {vendor[:20]:<20} {status}")
        
        if is_camera:
            found_cameras = True
            links = generate_access_links(dev['ip'])
            
            # Buscamos la URL del panel web
            http_status = "Puerto 80 Cerrado"
            if check_port(dev['ip'], HTTP_PORT):
                 http_status = f"Panel Web: http://{dev['ip']}:{HTTP_PORT}"

            print(f"   [+] {http_status}")
            print("   [!] PRUEBA EN VLC (Medio -> Abrir ubicación de red):")
            for link in links:
                print(f"       -> {link}")
            print("-" * 85)

    if not found_cameras:
        print("\nNo se detectaron cámaras con puertos RTSP abiertos en la red.")

if __name__ == "__main__":
    # Pausa ligera para no saturar la API de MAC vendors
    time.sleep(0.1) 
    main()