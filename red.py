#§N1
import socket, struct, subprocess, re, ipaddress, hashlib
PORT=5050
LIMIT=75*1024*1024

#§N2
def send(sock,data):
    if len(data)>LIMIT: raise ValueError('Paquete demasiado grande')
    sock.sendall(struct.pack('!I',len(data))+data)
def exact(sock,n):
    buf=bytearray()
    while len(buf)<n:
        part=sock.recv(min(n-len(buf),65536))
        if not part: raise ConnectionError('Conexión interrumpida')
        buf.extend(part)
    return bytes(buf)
def receive(sock):
    n=struct.unpack('!I',exact(sock,4))[0]
    if n>LIMIT: raise ValueError('Paquete demasiado grande')
    return exact(sock,n)
#§E1
def mac(ip):
    ip=str(ipaddress.IPv4Address(ip))
    try:
        out=subprocess.run(['arp','-a'],capture_output=True,text=True,errors='replace',timeout=5).stdout
        for line in out.splitlines():
            if re.search(r'(?<![\d.])'+re.escape(ip)+r'(?![\d.])',line):
                m=re.search(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}',line)
                if m: return m.group().replace('-',':')
    except (OSError,subprocess.TimeoutExpired): pass
    return 'No disponible (ARP requiere red local)'
#§N3
def fingerprint(pem): return hashlib.sha256(pem).hexdigest()
