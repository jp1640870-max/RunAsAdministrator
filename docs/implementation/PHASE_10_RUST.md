# Fase 10 — Evolución posterior (Rust)

## Decisión

No se inicia la migración del agente a Rust. La fase es explícitamente opcional y
depende de que la versión C# esté estable, firmada, desplegada y con paridad de
seguridad.

## Requisitos de entrada

- Fase 8 cerrada: instalación limpia, firmada y permitida por App Control.
- Fase 9 cerrada: pruebas de abuso, fuzzing, piloto y rollback probados.
- Contrato `AdminApi` e IPC v1 estables.
- Auditoría de 90 días y exportación CSV validadas en producción.
- Sin regresiones de TOCTOU, SID, rutas, hashes, publishers ni args.

## Alcance mínimo de una futura migración

1. Reescribir primero las piezas sin UI ni servicio: validación de política,
   hashes, rutas y framing.
2. Mantener el mismo contrato IPC y los mismos límites.
3. Comparar decisiones permitir/denegar contra el agente C# con una matriz de
   casos.
4. No cambiar la firma de políticas ni el almacén de llaves sin una migración
   explícita y reversible.
5. Conservar WPF/Rune y el agente C# como rollback hasta el sign-off.

## Estado

**No implementado.** No hay código Rust en este repositorio todavía.
