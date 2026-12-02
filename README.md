# SecureLink — Manual de instalación y defensa

## Instalación (Windows)
1. Instalar Python 3.11 o superior con Tkinter y pip.
2. Extraer el ZIP en las dos computadoras. Abrir la carpeta en VS Code.
3. En la terminal ejecutar `python -m pip install -r requirements.txt`.
4. Ejecutar `python main.py` en ambas computadoras.
5. Conectarlas a la misma red privada. En el receptor ejecutar `ipconfig` y localizar IPv4. Permitir TCP 5050 en el firewall solo para red privada.
6. En el receptor pulsar Iniciar receptor. Copiar su huella SHA-256 por un canal confiable al emisor.
7. En el emisor ingresar IPv4 y huella, escribir texto o seleccionar archivo y pulsar Cifrar y enviar.
8. El receptor muestra el texto o solicita dónde guardar el archivo validado.

## Pruebas
`python -m unittest -v` ejecuta cinco pruebas criptográficas. Para una demostración en una PC, iniciar receptor y usar 127.0.0.1 con la huella propia; no habrá MAC de contraparte. Para una prueba completa usar dos equipos en la misma LAN. Repetir el envío seleccionando BLAKE2b, SHA-512 o SHA-384. La última opción simula un hash original erróneo antes de calcular HMAC para alcanzar la última validación. No es un ataque real a HMAC.

## Archivos
- main.py: interfaz, hilos, emisor y receptor.
- crypto.py: hashes, RSA-OAEP, Camellia-CBC, HMAC y validaciones.
- red.py: TCP, delimitación de paquetes, ARP y huellas.
- test_crypto.py: pruebas positivas y negativas.

## Límites
Archivos de cualquier extensión hasta 50 MiB; IPv4; llaves efímeras por ejecución; MAC disponible solo si aparece en la tabla ARP de la LAN. No se almacenan archivos cifrados: los paquetes rechazados se descartan en memoria, sin garantía de borrado físico de RAM. El HMAC protege contra modificación del paquete con la clave secreta, pero no autentica la identidad del emisor; cualquier persona que conozca la llave pública puede generar su propio paquete válido. No hay prevención de repetición ni cifrado de metadatos. Prototipo educativo, no servicio de producción. No compartir llaves privadas. Las pruebas de interfaz y LAN deben hacerse en los equipos del equipo de trabajo.

## Entrega

Completar la portada y agregar la introducción y la conclusión que cada integrante redacte personalmente en [Documentacion.md](Documentacion.md). El programa cubre el alcance base de tres integrantes. Con cuatro integrantes se exige un módulo simétrico y uno asimétrico adicionales. Con cinco se exigen dos de cada tipo.

Subir el programa y la documentación a Google Drive o OneDrive, verificar desde una sesión sin permisos previos que el docente pueda descargarlos y colocar únicamente la liga en el aula virtual.
