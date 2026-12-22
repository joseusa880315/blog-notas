# Blog Notas

Web tipo blog/notas personales donde **solo el administrador** puede escribir notas y cada usuario solo puede ver las suyas.

## Funciones

- Inicio de sesión separado para **usuario** y **administrador**.
- El administrador puede:
  - Crear su cuenta de administrador (configuración inicial).
  - Crear usuarios uno por uno (usuario y contraseña).
  - Escribir notas dirigidas a un usuario específico (colocando su nombre de usuario).
  - Ver y eliminar notas/usuarios.
- Cada usuario:
  - Entra con su usuario y contraseña.
  - Ve únicamente las notas que el administrador escribió para él.

## Ejecutar en local

Requiere [Node.js](https://nodejs.org/).

```bash
node server.js
```

Luego abre http://localhost:3000

## Notas

- Los datos se guardan en `data.json` (se crea automáticamente al iniciar).
- En el primer inicio, si no existe un administrador, la web te pedirá crear la cuenta de administrador.
