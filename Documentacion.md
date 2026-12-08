# Universidad Autónoma de Aguascalientes
## Sistema de comunicación segura mediante cifrado híbrido
Materia: Seguridad informática [confirmar nombre oficial]
Docente: [nombre]
Integrantes: [1], [2], [3]
Fecha: [fecha de entrega]

## Índice
1. Introducciones individuales
2. Objetivo
3. Marco teórico
4. Arquitectura
5. Emisor
6. Receptor
7. Pruebas y evidencias
8. Seguridad y limitaciones
9. Conclusiones individuales
10. Bibliografía

## 1. Introducciones individuales

### Integrante 1 · [Nombre]
En este proyecto pude aplicar lo aprendido en clase al envío de mensajes y archivos entre dos equipos. Con SecureLink entendí cómo el cifrado protege el contenido y cómo las verificaciones de integridad permiten detectar cambios durante la transmisión.

### Integrante 2 · [Nombre]
[Introducción personal sobre la integridad de datos y los riesgos de alteración.]

### Integrante 3 · [Nombre]
[Introducción personal sobre la comunicación en red y el intercambio de llaves.]

## 2. Objetivo
Desarrollar un sistema de comunicación entre computadoras que permita transferir mensajes y documentos mediante cifrado híbrido, aplicando Camellia para proteger el contenido, RSA para transportar la clave simétrica y SHA-384, SHA-512 y BLAKE2b para comprobar la integridad en distintas etapas de la transmisión. Implementar mecanismos de rechazo ante alteraciones y registrar las operaciones sin exponer las claves privadas.

## 3. Marco teórico
El cifrado simétrico emplea una misma clave para cifrar y descifrar. Camellia es un algoritmo de bloques de 128 bits; se utiliza una clave aleatoria de 256 bits y el modo CBC con un vector de inicialización aleatorio de 16 bytes, además de relleno PKCS7. RSA es un algoritmo asimétrico que utiliza un par de llaves relacionadas matemáticamente. Se usa RSA de 2048 bits con OAEP y SHA-256 para envolver la clave de Camellia. Los hashes producen resúmenes de longitud fija y no son mecanismos de cifrado. SHA-384 produce 384 bits, SHA-512 produce 512 bits y BLAKE2b produce 512 bits con su tamaño predeterminado. Los hashes sin clave no autentican por sí mismos un mensaje. Se añade HMAC-SHA256 para comprobar el paquete completo con la clave de sesión. La huella de la llave pública del receptor se verifica por un canal independiente.

## 4. Arquitectura
El sistema usa una arquitectura cliente-servidor sobre TCP, puerto 5050, con el mismo programa en ambos equipos. La interfaz Tkinter permite configurar destino, seleccionar contenido, iniciar el receptor y observar el registro. red.py implementa tramas con longitud de cuatro bytes, ARP y huellas. crypto.py concentra las operaciones criptográficas. main.py coordina los módulos con hilos para evitar bloquear la interfaz durante la comunicación. Las llaves RSA se generan en cada ejecución y la privada permanece en memoria local. El protocolo intercambia primero una solicitud de llave pública y la llave PEM; después transmite un objeto JSON con nombre, tipo, IV, contenido cifrado, clave cifrada, los tres hashes y HMAC. Base64 representa los campos binarios, sin proporcionar cifrado por sí mismo.

## 5. Emisor
1. Introducir IP y conectar mediante TCP; consultar MAC mediante ARP. Solicitar la llave pública RSA y comparar su huella con la obtenida por un canal confiable.
2. Capturar texto UTF-8 o leer los bytes de un documento.
3. Calcular SHA-384 del contenido original.
4. Generar una clave aleatoria de 32 bytes y un IV de 16 bytes; cifrar con Camellia-CBC y proteger la clave con RSA-OAEP.
5. Calcular SHA-512 sobre los bytes cifrados.
6. Calcular BLAKE2b sobre la clave cifrada y HMAC sobre el paquete serializado. Enviar y esperar respuesta.

## 6. Receptor
1. Escuchar conexiones y entregar la llave pública cuando se solicite.
2. Validar BLAKE2b antes de utilizar RSA. Rechazar si no coincide.
3. Recuperar la clave simétrica utilizando la llave privada RSA.
4. Validar SHA-512 del contenido cifrado y verificar HMAC antes de descifrar.
5. Descifrar mediante Camellia y retirar el relleno PKCS7.
6. Comparar SHA-384 del resultado con el original recibido. Si coincide, encolar únicamente el tipo, el nombre y el contenido validado para mostrarlo o guardarlo. El paquete cifrado se procesa en memoria y queda descartado al terminar su procesamiento. Si falla una validación, se registra el rechazo y se devuelve un error al emisor.

## 7. Pruebas y evidencias
| Prueba | Resultado |
| --- | --- |
| Pruebas unitarias de criptografía | 5 aprobadas. Incluyen ida y vuelta de archivo binario y rechazo por BLAKE2b, SHA-512, SHA-384 y HMAC. |
| Integración TCP en 127.0.0.1, con el emisor y el receptor de la aplicación | Texto y archivo binario con extensión personalizada validados. Los bytes recibidos coincidieron con los originales. |
| Integración TCP con las tres opciones de alteración | Cada opción fue rechazada en la validación correspondiente. Ningún contenido rechazado se encoló para mostrar o guardar. |
| Integración TCP con huella RSA incorrecta | El emisor canceló el envío. Un envío válido posterior fue aceptado. |

Para la defensa, registrar en dos equipos de la misma LAN la MAC obtenida mediante ARP, el intercambio de llave, el envío de texto, el guardado de un documento y los tres rechazos. Las pruebas TCP anteriores se ejecutaron sin abrir la interfaz Tkinter.

## 8. Seguridad y limitaciones
El sistema protege la confidencialidad del contenido y verifica la integridad del paquete. La huella RSA reduce el riesgo de sustitución de llave si se obtiene por un canal confiable. El HMAC impide modificar un paquete existente sin conocer su clave de sesión, pero no impide que un tercero genere su propio paquete usando la llave pública: no hay autenticación del emisor. Tampoco se evita la repetición de paquetes. Se recomienda agregar firmas digitales y protección contra repetición en una futura versión. La dirección MAC es informativa, no prueba de identidad, y solo se obtiene en la red local si está en ARP. No se guardan archivos cifrados en disco; descartarlos en memoria no garantiza el borrado físico de RAM. Se limita el tamaño a 50 MiB y no se ocultan los metadatos. El prototipo no debe exponerse a Internet.

## 9. Conclusiones individuales

Cada integrante debe relacionar las vulnerabilidades estudiadas en clase con medidas concretas y explicar su participación en el proyecto.

### Integrante 1 · [Nombre]
Las pruebas me ayudaron a relacionar cada riesgo con una medida concreta. Usé el cifrado para proteger el contenido, la huella de la llave pública para reducir el riesgo de suplantación y los hashes para detectar alteraciones. Al probar un envío con el SHA-384 modificado, comprobé que el receptor rechazó el mensaje antes de mostrarlo.

### Integrante 2 · [Nombre]
[Conclusión personal.]

### Integrante 3 · [Nombre]
[Conclusión personal.]

## 10. Bibliografía
- Python Software Foundation. hashlib: https://docs.python.org/3/library/hashlib.html
- Python Software Foundation. socket: https://docs.python.org/3/library/socket.html
- PyCA. Cryptography, symmetric encryption: https://cryptography.io/en/stable/hazmat/primitives/symmetric-encryption/
- PyCA. RSA: https://cryptography.io/en/stable/hazmat/primitives/asymmetric/rsa/
- IETF. RFC 3713, Camellia: https://www.rfc-editor.org/rfc/rfc3713
