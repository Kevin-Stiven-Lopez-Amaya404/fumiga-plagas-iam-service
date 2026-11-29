# fumiga-plagas-iam-service

Microservicio **iam** de Fumiga Plagas (ADR-004). Identidad y acceso: login, usuarios, roles y emisión del JWT.

- **Puerto:** 8091 (`FUMIGA_IAM_PORT`). La web y el móvil entran por el gateway en :8080 (`fumiga-plagas-infra`).
- **Rutas:** `/api/v1/auth/**`
- **Base de datos:** esquema `iam`, migrado por [`fumiga-plagas-iam-db`](https://github.com/Kevin-Stiven-Lopez-Amaya404/fumiga-plagas-iam-db).
- **Contrato:** [`fumiga-plagas-contracts`](https://github.com/Kevin-Stiven-Lopez-Amaya404/fumiga-plagas-contracts).

## Estructura (DDD + hexagonal)
| Módulo | Qué contiene |
|---|---|
| `iam-core` | Dominio y casos de uso puros (un caso de uso por HU, puertos in/out). Sin Spring. |
| `iam-adapters` | Adaptadores: REST (in), JDBC y otros servicios (out), wiring del módulo. |
| `iam-app` | Arranque Spring Boot, seguridad (JWT) y `application.yml`. |
| `platform` | Filtro JWT, sobre de errores, outbox. Copia común a los 3 servicios. |

> shortcut: `platform` está copiado en cada servicio. Si cambia, cámbialo en los 3; cuando cambie seguido, publicarlo como librería (GitHub Packages).

## Arrancar
```bash
# 1. Postgres + migraciones + gateway: ver fumiga-plagas-infra
# 2. Variables de fumiga-plagas-infra/.env (FUMIGA_DB_PASSWORD, FUMIGA_JWT_SECRET, FUMIGA_CORS_ALLOWED_ORIGINS)
mvn -q install -DskipTests
mvn -pl iam-app spring-boot:run
```

## Pruebas
`mvn verify`. La CI las corre en cada PR.
