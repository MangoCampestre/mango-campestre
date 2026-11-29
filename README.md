# 🥭 SISTEMA WEB DE GESTIÓN, RESTAURANTE Y PUNTO DE VENTA (POS)
## MANGO CAMPESTRE

Sistema web profesional, moderno, rápido e intuitivo diseñado específicamente para administrar todas las operaciones gastronómicas, comensales, tabletas para meseros, control de caja y cuentas de **Mango Campestre**.

---

## 🌟 Características Principales del Sistema

1. **Moneda Principal y Divisas Extranjeras:**
   - Moneda base interna: **Córdoba Nicaragüense (C$)**.
   - Pagos multimoneda en **Córdobas (C$)**, **Dólares Estadounidenses (USD)** y **Euros (EUR)**.
   - Tasas de cambio manuales configurables con preservación del registro histórico por transacción.
   - Reglas de redondeo y cantidad de decimales configurables.

2. **Panel Principal (Dashboard Estadístico):**
   - Ventas en tiempo real: hoy, semana en curso y mes.
   - Conteo de pedidos (totales, pendientes, pagados).
   - Mesas y cuentas activas abiertas.
   - Desglose de ingresos por método de pago (**Cash C$, USD, EUR, POS, Revolut, Wise, PayPal**).
   - Ranking de productos más vendidos.
   - Gráfico de barras de ventas por hora del día.
   - Resumen y balance de dinero físico en caja.

3. **Punto de Venta Visual & Táctil (POS):**
   - Catálogo rápido con filtros de categorías y buscador instantáneo.
   - Tarjetas de productos con fotos reales, precios en C$ y equivalencia en USD.
   - Carrito / comanda lateral con incremento/decremento rápido, notas especiales por producto ("sin cebolla", "término medio"), descuentos autorizados y recargos.
   - Asignación rápida a mesa o cuenta de barra / para llevar.

4. **Procesamiento de Pagos y Cierre de Cuentas (Checkout Modal):**
   - Ventana modal amplia, clara y profesional.
   - Resumen completo editable dentro de la misma ventana (ajustar cantidades, agregar o quitar ítems).
   - **Calculadora visual grande de Dinero Recibido y Vuelto**:
     - Botones rápidos de denominación (C$100, C$200, C$500, C$1,000, o $10, $20, $50).
     - Caja destacada gigante verde con **"VUELTO A ENTREGAR"** o roja con alerta **"FALTA DINERO"**.
   - Pagos divididos (**Split Payment**): distribución libre entre varios métodos (ej. C$500 Cash + C$200 POS + C$150 PayPal) con validación estricta de balance exacto.
   - Separación estricta: los cobros electrónicos (POS, Revolut, Wise, PayPal) no se suman al efectivo físico en caja.

5. **Cargar Consumo a Cuenta de Huésped (Hostel):**
   - Opción **"AGREGAR A CUENTA"** en la ventana de pago.
   - Búsqueda de huésped por nombre, habitación o código de reserva.
   - Comprobante diferenciado: **"COMPROBANTE DE CONSUMO A HABITACIÓN - CUENTA PENDIENTE"**.
   - Módulo independiente de Huéspedes para consultar el estado de cuenta acumulado, fechas, horas, mesero responsable, realizar abonos parciales o liquidar la cuenta total.

6. **Pedidos desde Tabletas y Móviles (Modo Mesero):**
   - Interfaz táctil adaptada a pantallas táctiles con botones grandes y espaciados.
   - Selección visual de mesa -> Menú por categorías -> Notas especiales -> Enviar a Cocina con un toque.
   - Sincronización instantánea en tiempo real sin recargar página.
   - Múltiples meseros pueden tomar comandas simultáneamente.
   - Posibilidad de agregar productos a una cuenta ya abierta sin sobrescribir.

7. **Pantalla de Cocina & Bar (KDS en Tiempo Real):**
   - Cronómetro de tiempo transcurrido por comanda.
   - Alerta sonara agradable (Web Audio API) cada vez que ingresa un nuevo pedido.
   - Botones de cambio de estado: *Nuevo -> En Preparación -> Listo para Servir -> Entregado*.

8. **Control y Plano de Mesas:**
   - Indicadores visuales de estado: Verde (Disponible), Azul (Ocupada), Amarillo (Pedido Pendiente).
   - Apertura de comanda, cobro directo en POS y traslado de cuenta de una mesa a otra.

9. **Control de Caja y Arqueo Oficial:**
   - Apertura de caja con fondo inicial en C$, USD y EUR.
   - Registro de entradas (sencillo) y salidas (gastos operativos con categoría y justificación).
   - Arqueo físico de cierre: comparación entre dinero esperado vs. dinero contado físico con cálculo de diferencias (cuadrado, faltante o sobrante).
   - Generación e impresión del Reporte Oficial de Cierre de Caja.

10. **Impresión Térmica:**
    - Diseñado con soporte `@media print` para impresoras térmicas de **58 mm** y **80 mm**.
    - Reimpresión desde el historial de ventas en cualquier momento.

11. **Historial de Ventas y Anulaciones Autorizadas:**
    - Filtros por fecha, día, semana, mes, estado, cajero y ticket.
    - Procedimiento autorizado de anulación con motivo obligatorio preservando el registro original para auditoría.

12. **Seguridad y Persistencia:**
    - Base de datos real persistente en JSON con escrituras atómicas (protección contra cortes de energía).
    - Descarga de respaldo en 1 clic y restauración de base de datos.
    - Cifrado seguro de contraseñas con salt (PBKDF2/SHA-512) y PIN para tabletas.

---

## 🚀 Cómo Iniciar el Sistema en Windows

1. Haga doble clic en el archivo **`iniciar_sistema.bat`** (ubicado en esta misma carpeta).
2. O desde PowerShell/CMD, ejecute:
   ```powershell
   node server.js
   ```
3. Abra su navegador web en:
   ```
   http://localhost:3000
   ```

---

## 📱 Cómo Conectar Tabletas y Celulares (Red Wi-Fi Local)

El servidor escucha en `0.0.0.0:3000`. Cualquier dispositivo conectado a la misma red Wi-Fi del restaurante/hostel puede acceder abriendo el navegador en la IP local que muestra la consola al iniciar, por ejemplo:
```
http://192.168.88.12:3000
```

---

## 👥 Usuarios y Credenciales Iniciales

El sistema incluye usuarios preconfigurados listos para operar:

| Rol | Usuario | Contraseña | PIN Rápido (Tableta) | Permisos |
|---|---|---|---|---|
| **Administrador** | `admin` | `admin123` | `9999` | Acceso total, catálogo, usuarios, tasas y configuración |
| **Cajero** | `cajero` | `cajero123` | `1234` | POS, Cobros, Cierre de Caja, Historial y Huéspedes |
| **Mesero** | `mesero` | `mesero123` | `5678` | Modo Tableta, toma de pedidos y mesas |
| **Cocina / Bar** | `cocina` | `cocina123` | `0000` | Pantalla KDS de preparación de pedidos |

*Nota: Puede crear más usuarios o modificar contraseñas y permisos en el módulo **Usuarios & Permisos**.*

---

## 📁 Estructura del Proyecto

```
Restaurante/
├── data/
│   ├── database.json        # Base de datos real persistente
│   └── backups/              # Copias de seguridad automáticas
├── public/
│   ├── css/
│   │   └── app.css           # Estilos táctiles, KDS, POS e impresión térmica
│   ├── js/
│   │   └── app.js            # Motor frontend SPA y lógica de negocio
│   └── index.html            # Interfaz de usuario completa con modales
├── src/
│   ├── auth.js               # Autenticación, tokens de sesión y PIN
│   ├── db.js                 # Motor de base de datos ACID atómico y auditoría
│   ├── events.js             # Transmisor SSE en tiempo real para tabletas/KDS
│   └── router.js             # Endpoints de la API RESTful
├── server.js                 # Servidor HTTP centralizado
├── iniciar_sistema.bat       # Acceso directo de inicio para Windows
└── package.json              # Configuración del paquete
```

---
*Desarrollado para **Mango Campestre** - Nicaragua.*
