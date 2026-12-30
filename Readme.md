# Práctica 1 de DevSecOps en ROS 2 Jazzy

## Parte 1 · Análisis de dependencias y vulnerabilidades

Para esta parte usamos la imagen `practica1-ros2:demo`. El [Dockerfile](ros2-demo/Dockerfile) parte de `ros:jazzy-ros-base` y le añade [robot_node.py](ros2-demo/robot_node.py). Cuando ejecutamos el contenedor, el programa crea un nodo de ROS 2, escribe `Supply chain demo` y termina.


### 1. Identificar las dependencias directas y transitivas

El Dockerfile ejecuta el programa con `python3` y el código importa `rclpy`, la biblioteca que permite usar ROS 2 desde Python. Son las dos dependencias directas del ejemplo.

Para ver de qué otros paquetes depende `rclpy`, consultamos los paquetes instalados en la imagen. El campo `Depends` muestra las dependencias que declara cada paquete:

```bash
docker run --rm --network none practica1-ros2:demo dpkg-query -W \
  -f='${binary:Package}\t${Version}\t${Depends}\n' \
  python3 ros-jazzy-rclpy ros-jazzy-rcl ros-jazzy-rmw
```

| Paquete | Versión instalada | Cómo entra en el proyecto |
| --- | --- | --- |
| `python3` | `3.12.3-0ubuntu2.1` | Directa. El Dockerfile lo usa para ejecutar el script. |
| `ros-jazzy-rclpy` | `7.1.13-1noble.20261105.084753` | Directa. El script importa `rclpy` para crear el nodo. |
| `ros-jazzy-rcl` | `9.2.11-1noble.20261105.083913` | Transitiva. `rclpy` usa esta biblioteca de ROS 2. |
| `ros-jazzy-rmw` | `7.3.4-1noble.20261104.092047` | Transitiva. `rclpy` y `rcl` dependen de ella para la comunicación de ROS 2. |

### 2. Escanear la imagen seleccionada

El escaneo se hizo el 29 de diciembre de 2026 con Trivy 0.77.0. Trivy encontró 463 paquetes del sistema en la imagen, que está basada en Ubuntu 24.04. Los resultados pueden variar si la prueba se ha realizado en otra fecha.

```bash
trivy --version
trivy image --image-src docker --scanners vuln --format json \
  --output trivy-report.json practica1-ros2:demo
```

### 3. Clasificar los hallazgos por gravedad y versión afectada

El resultado completo está en trivy-report.json. Para contar los hallazgos por gravedad usamos este comando:

```bash
jq -r '.Results[]?.Vulnerabilities[]?.Severity' trivy-report.json |
  sort | uniq -c
```
Para contar en cuántos avisos Trivy indica una versión corregida, filtramos las entradas que tienen el campo `FixedVersion` relleno:

```bash
jq -r '.Results[]?.Vulnerabilities[]? |
  select((.FixedVersion // "") != "") | .Severity' trivy-report.json |
  sort | uniq -c
```

| Gravedad | Hallazgos | Con versión corregida indicada |
| --- | ---: | ---: |
| Crítica | 47 | 29 |
| Alta | 683 | 300 |
| Media | 1.699 | 748 |
| Baja | 1.331 | 616 |
| **Total** | **3.760** | **1.693** |

Después agrupamos los hallazgos críticos por paquete para saber por dónde empezar a mirar:

```bash
jq -r '.Results[]?.Vulnerabilities[]? |
  select(.Severity == "CRITICAL") | .PkgName' trivy-report.json |
  sort | uniq -c
```

```text
47 linux-libc-dev
```

Los 47 hallazgos críticos corresponden a `linux-libc-dev`. Para ver qué versión afecta a cada aviso y si Trivy indica una corrección, podemos consultar los avisos de ese paquete de forma individual:

```bash
jq -r '.Results[]?.Vulnerabilities[]? |
  select(.Severity == "CRITICAL" and .PkgName == "linux-libc-dev") |
  [.VulnerabilityID, .InstalledVersion, (.FixedVersion // "")] | @tsv' trivy-report.json
```

Por ejemplo, estas son dos entradas del informe. Los dos avisos tienen gravedad crítica y corresponden a la misma versión instalada del paquete:

| Aviso de `linux-libc-dev` | Versión instalada | Versión corregida según Trivy |
| --- | --- | --- |
| `CVE-2026-100026` | `6.8.0-151.151` | `6.8.0-163.163` |
| `CVE-2026-139103` | `6.8.0-151.151` | El informe no indica una. |

Hay muchos más avisos, los que están corregidos lo están en la versión 6.8.0-163.163.

### 4. Evaluar el alcance, la exposición y el impacto operativo

Trivy encontró los 47 avisos críticos en `linux-libc-dev`. El paquete trae principalmente cabeceras en `/usr/include`. Son archivos que se usan para compilar programas. Nuestro nodo arranca ejecutando un script Python que usa bibliotecas de ROS ya compiladas. En ese arranque no hay un paso de compilación que use las cabeceras.

El nodo solo escribe `Supply chain demo` y termina. Si fallara antes de terminar, podríamos perder ese mensaje, nada grabe. En un robot real, el impacto dependería de la función del nodo, por ejemplo, si lee un sensor o controla un motor. Si la aplicación se ejecuta ya preparada y el robot no compila código, las cabeceras de linux-libc-dev no se usan en ese arranque, aunque los 47 avisos indican qué hay que revisarlo y, para conocer el riesgo real, habría que comprobar si los fallos pueden producirse en el entorno donde se usa el nodo.

### 5. Proponer correcciones o documentar excepciones

Empezaría por comprobar si el nodo funciona con una imagen que prescinda de `linux-libc-dev`, ya que el ejemplo no compila código al arrancar. Si necesitamos conservar el paquete, comprobaría si está disponible la versión `6.8.0-163.163`, que Trivy indica como corrección para 29 de los 47 avisos críticos. En cualquiera de los dos casos, volvería a ejecutar el nodo y a escanear la imagen para ver qué avisos quedan.

Si quedara un aviso relevante pendiente y hubiera que seguir con la práctica, documentaría qué aviso es, por qué se acepta el riesgo en la prueba sin red, quién lo revisará y cuándo. Esa excepción solo valdría para la prueba de laboratorio. El informe de esta parte corresponde a la imagen original; los cambios quedan como propuestas.

## Parte 2 · Inventario de componentes (SBOM)

Un **SBOM** es una lista de lo que lleva el programa o la imagen, por ejemplo, Python y las bibliotecas de ROS. En la Parte 1 usamos Trivy para buscar avisos de seguridad. En esta parte usamos **Syft** para saber qué paquetes hay y comprobar qué cambia al actualizar uno de ellos.

### 1. Generar los inventarios del código y de la imagen

Desde la carpeta de la práctica, usamos **Syft 1.57.2** para guardar dos inventarios en formato **CycloneDX 1.7**. El primer comando de Syft mira la carpeta `ros2-demo` y el segundo mira la imagen Docker `practica1-ros2:demo`.

```bash
mkdir -p sbom
syft dir:./ros2-demo -o cyclonedx-json=sbom/source-before.cdx.json
syft docker:practica1-ros2:demo -o cyclonedx-json=sbom/image-before.cdx.json
```

Cada comando guarda su resultado completo en un archivo. Ya tenemos el [inventario del código](sbom/source-before.cdx.json) y el [inventario de la imagen original](sbom/image-before.cdx.json).

### 2. Leer los nombres, versiones, licencias y dependencias

Para leer una parte del inventario usamos `jq`. Elegimos **`linux-libc-dev`** porque es el paquete que vamos a actualizar, y **`apt`** porque su entrada permite ver un ejemplo de licencia. El comando muestra solo esos dos paquetes en la terminal. El JSON sigue guardando el inventario completo.

```bash
jq '.components[] | select(.name == "linux-libc-dev" or .name == "apt") |
  {name, version, purl, licenses}' sbom/image-before.cdx.json
```

| Paquete | Versión en la imagen original | Qué dice el SBOM sobre su licencia |
| --- | --- | --- |
| `linux-libc-dev` | `6.8.0-151.151` | Syft registró un código sha256:…. El nombre de la licencia queda por comprobar. |
| `apt` | `2.8.4ubuntu0.1` | Entre las licencias que indica Syft pone GPL-2.0-or-later. |

El campo purl es el identificador de cada paquete. En el apartado dependencies del JSON también se puede ver qué paquete necesita a cuál. Por ejemplo, "ros-jazzy-rclpy" aparece enlazado a "ros-jazzy-rcl" y "ros-jazzy-rmw".

### 3. Comparar el código fuente con la imagen

Ejecutamos este comando:
```bash
jq '{archivo: input_filename, paquetes: (
  [.components[]? | select(.purl) | [.name, .version, .purl]] | unique | length
)}' sbom/source-before.cdx.json sbom/image-before.cdx.json
```

| Dónde miró Syft | Paquetes distintos que encontró |
| --- | --- |
| Carpeta `ros2-demo` | 0 |
| Imagen `practica1-ros2:demo` | 758 |

La carpeta contiene el script y el Dockerfile, pero Syft no sacó de esos archivos una lista de paquetes instalados. Por otro lado, en el SBOM de la imagen se han encontrado 758 paquetes distintos.



### 4. Actualizar una dependencia y repetir el inventario



Elegimos linux-libc-dev porque los avisos críticos de la Parte 1 aparecen asociados a ese paquete. Sabemos que estaba instalada la 6.8.0-151.151 y que en la versión 6.8.0-163.163 muchos de los avisos estaban solucionados


El Dockerfile.actualizado parte de la imagen que ya tiene ROS 2 y nuestro script. A continuación instala linux-libc-dev en la versión 6.8.0-163.163. Para construir esa segunda imagen usamos:

```bash
docker build -f ros2-demo/Dockerfile.actualizado \
  -t practica1-ros2:actualizada ./ros2-demo
```


Después ejecutamos estos dos comandos:

```bash
docker run --rm --network none practica1-ros2:actualizada
docker run --rm --network none practica1-ros2:actualizada dpkg-query -W linux-libc-dev
```

El primero arranca el nodo sin red. Vimos Supply chain demo, así que el programa volvió a arrancar y terminar. El segundo pregunta qué versión del paquete está instalada en la imagen nueva y nos responde 6.8.0-163.163, justo lo que espeabamos.


Pasamos Syft otra vez por la carpeta y guardamos los resultados en archivos que terminan en after, y para los inventarios originales añadimos la etiqueta before.

```bash
syft dir:./ros2-demo -o cyclonedx-json=sbom/source-after.cdx.json
syft docker:practica1-ros2:actualizada -o cyclonedx-json=sbom/image-after.cdx.json
```


### 5. Qué cambió y qué podemos concluir

Queríamos saber si al actualizar `linux-libc-dev` había cambiado algún otro paquete. Para verlo, creamos la función paquetes() que lee un SBOM y prepara una lista con una línea por paquete. En cada línea pone el nombre, la versión y el identificador. `diff` compara la lista de la imagen anterior con la de la nueva.

```bash
paquetes() {
  jq -r '.components[]? | select(.purl) | [.name, .version, .purl] | @tsv' "$1" | sort -u
}

diff -U 0 --label imagen-original --label imagen-actualizada \
  <(paquetes sbom/image-before.cdx.json) <(paquetes sbom/image-after.cdx.json)
```

La salida mostró una línea con "-" para linux-libc-dev 6.8.0-151.151 y una con "+" para linux-libc-dev 6.8.0-163.163. Eso significa que la versión de ese paquete fue el único cambio en las listas comparadas.

En esta parte comprobamos qué versión quedó instalada y que el nodo seguía arrancando. Para saber qué avisos de seguridad desaparecieron haría falta pasar Trivy a la imagen actualizada. 

## Parte 3 · Integridad y procedencia

### 1. Identificar el repositorio, el commit y el flujo de trabajo

El repositorio es https://github.com/rdiazs-le/devops_sem2 y la rama usada es main. El commit es c120b38afe8be662d3aa9a34a9e75faf47bfd84c.

El flujo .github/workflows/provenance.yml se lanza manualmente en GitHub Actions. Toma ros2-demo/robot_node.py del commit seleccionado y lo empaqueta en robot-demo.tar.gz.

### 2. Calcular el SHA-256 del archivo

Con git archive creamos robot-demo.tar.gz a partir del commit anterior. Calculamos su SHA-256 con `sha256sum robot-demo.tar.gz | tee robot-demo.sha256` y guardamos esta huella en robot-demo.sha256:

```text
7ccdb996f92459d40aaed9115f8f91fa98cd6347000ceb051c5710d1f2a54f2b
```

Al ejecutar `sha256sum -c robot-demo.sha256` salió `robot-demo.tar.gz: OK`, así que la huella guardada coincide con el archivo.

### 3. Firmar el archivo y comprobar la firma

Usamos Cosign para firmar `robot-demo.tar.gz`. Cosign creó dos claves:

- La clave privada sirve para firmar. La guardamos en ~/.local/share/practica1-cosign/cosign.key, fuera del repositorio.
- La clave pública sirve para comprobar la firma. Dejamos una copia en cosign.pub, en la carpeta de la práctica.

Guardamos la firma en robot-demo.bundle.json, junto al comprimido. Para comprobarla, le dimos a Cosign el comprimido, la firma y la clave pública. Respondió Verified OK: el archivo que comprobamos coincide con el que firmamos.

### 4. Cambiar una copia y repetir la comprobación

Hicimos una copia llamada robot-demo-modificado.tar.gz y añadimos un salto de línea al final. El archivo original quedó intacto.

Volvimos a usar la firma del original para comprobar la copia. Cosign respondió invalid signature y devolvió el código 1. Eso confirma que la firma ya no coincide con la copia, aunque solo hayamos añadido un byte.

### 5. Generar y comprobar la procedencia

En la ejecución 52665685169, GitHub creó un nuevo robot-demo.tar.gz. También creó un comprobante que dice de qué versión del código salió el archivo y qué flujo lo creó, la atestación.

Descargamos el archivo en evidencia-github/robot-demo.tar.gz y lo comprobamos con "gh attestation verify". El mensaje "Verification succeeded!" confirmó que se creó en el repositorio "rdiazs-le/devops_sem2", con el flujo ".github/workflows/provenance.yml" de la rama "main" y el commit `5a40a3eccb1a0f69338e7733fcca684446bde4d3`.

## Parte 4 · Automatizar los controles en GitHub Actions

### Construir la imagen y guardar los resultados

El flujo .github/workflows/seguridad.yml se lanza manualmente. Trivy analiza la carpeta del código. Después, Docker construye la imagen y prueba que el nodo muestra "Supply chain demo". Trivy analiza también la imagen y Syft genera su inventario de paquetes.

GitHub guarda los tres archivos en informes-seguridad: trivy-codigo.json, trivy-imagen.json y sbom.cdx.json. El paso que los guarda tiene if: always() para que sigan disponibles aunque falle otro paso.

### Bloquear el avance si hay avisos altos o críticos

La regla cuenta los avisos HIGH y CRITICAL de los dos escaneos. Si encuentra alguno, marca ese paso como fallido con "exit 1".

En la ejecución 52670803188, Trivy encontró 403 avisos de esos niveles: 385 altos y 18 críticos, todos en el informe de la imagen. El flujo se bloqueó como estaba previsto y los tres informes quedaron disponibles para descargar.

### Comprobar la procedencia antes del despliegue

Guardamos la imagen que acabamos de escanear en `imagen-ros2.tar.gz`. GitHub Actions generó su atestación, un comprobante que dice qué flujo y qué commit crearon el archivo. Después, `gh attestation verify` comprobó que la huella, el repositorio, el flujo y el commit coincidían con lo esperado.

En la ejecución 52672106737, la procedencia se verificó correctamente, pero el flujo volvió a encontrar 403 avisos altos o críticos. Por eso GitHub omitió el paso de autorizar el despliegue de prueba. Los informes, la huella de la imagen y la atestación quedaron en "informes-seguridad". GitHub registró que la comprobación pasó. El archivo de texto estaba vacío, así que ajustamos el flujo local para que las próximas ejecuciones guarden el resultado en JSON.

### Autorización

Solo se autoriza si la comprobación de procedencia pasa y los informes contienen cero avisos altos o críticos. En esta ejecución la decisión fue no autorizar el despliegue.


## Recomendación final de despliegue

La recomendación es mantener bloqueado el despliegue de la imagen analizada. GitHub confirmó de dónde salió la imagen y el nodo arrancó, pero el escaneo encontró 385 avisos altos y 18 críticos. El siguiente paso sería revisar cuáles afectan al entorno de uso, aplicar las correcciones disponibles y volver a escanear la imagen.


## Use of AI
Se ha empleado la IA como copiloto para entender a fondo cómo usar las diferentes herramientas y repasar si las acciones que estaba llevando a cabo eran las correctas. También se ha usado para escribir correctamente los comandos de terminal y los archicos .yaml. 