# Hom.ie — Tu hogar en orden

Hom.ie es una aplicación web para organizar la vida de un hogar compartido. Reúne las tareas, los gastos y los acuerdos de convivencia en un mismo lugar para que cada integrante pueda ver qué le toca y qué está pendiente.

[Abrir Hom.ie en GitHub Pages](https://sfreminvillei.github.io/hom.ie/)

## Qué podés hacer

- **Organizar la convivencia.** Creá un hogar y gestioná los perfiles, roles y responsabilidades de quienes viven en él.
- **Llevar las finanzas del hogar.** Registrá gastos compartidos, servicios, ingresos y pagos. Consultá presupuestos y metas de ahorro.
- **Planificar tareas y cuidados.** Revisá el calendario y la agenda, asigná tareas y llevá el seguimiento de plantas y mascotas.
- **Preparar compras y guardar notas.** Mantené listas de compras, revisá el inventario y guardá recordatorios del hogar.

## Primeros pasos

Abrí la aplicación y creá un hogar o importá un archivo de Hom.ie que ya tengas. Usá la clave de tu perfil para desbloquearlo.

La aplicación guarda el hogar cifrado en el almacenamiento local del navegador. Cada navegador, perfil y dominio conserva su propia copia. Para trasladar un hogar de Netlify a GitHub Pages, exportalo desde Netlify e importá el archivo cifrado en GitHub Pages.

## Versión de este repositorio

La base de este repositorio es el despliegue de Netlify `6af57e64f1dec58767cd493b`, importado en el commit [`a4f6f69`](https://github.com/sfreminvillei/hom.ie/commit/a4f6f696888ea721431b55f01b29ca26588f9e50). GitHub Pages publica desde la raíz de `main`.

## Desarrollo local

Hom.ie usa HTML, CSS y JavaScript sin paso de compilación. Desde la raíz del repositorio, iniciá un servidor local con Python 3:

```sh
python3 -m http.server 8000
```

Abrí [http://localhost:8000](http://localhost:8000). La aplicación carga `index.html`, con la lógica en `app.js` y `v2.js`, los estilos en `style.css` y `v2.css`, y los recursos en `assets/` y `vendor/`.
