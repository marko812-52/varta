# syntax=docker/dockerfile:1
#
# sec-auditor у контейнері. Сканер працює ЛОКАЛЬНО на вашому комп'ютері, не в хмарі.
#
#   docker build -t sec-auditor .
#   docker run --rm -p 127.0.0.1:8765:8765 -v sec-auditor-data:/data sec-auditor
#
# Потім відкрийте посилання з токеном, яке контейнер надрукує в журнал.
#
# * Порт публікуємо ЛИШЕ на 127.0.0.1 комп'ютера. Без `127.0.0.1:` Docker відкрив би інтерфейс
#   усій мережі.
# * Усередині контейнера `localhost` — це сам контейнер, а не ваш комп'ютер. Ваш комп'ютер для
#   нього — `host.docker.internal`: це приватна адреса, тож перевірка лише після «це моя мережа».
# * Доступ з телефона в контейнері вимкнено: адреса контейнера — не ваша домашня мережа.
# * Звіти й дозволи — у томі /data. Дозволи містять персональні дані: не публікуйте том.

# --- збірка: wheel і точний список залежностей з хешами з uv.lock ----------------------------
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.0 /uv /usr/local/bin/uv
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE* ./
COPY src ./src
RUN uv build --wheel --out-dir /dist \
 && uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /dist/requirements.txt

# --- образ: лише Python, залежності й програма; без компіляторів і без uv -------------------------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEC_AUDITOR_HOME=/data
COPY --from=build /dist /tmp/dist
# --require-hashes: кожен пакет має збігтися з хешем у uv.lock — підмінений пакет не встановиться.
RUN pip install --no-cache-dir --require-hashes -r /tmp/dist/requirements.txt \
 && pip install --no-cache-dir --no-deps /tmp/dist/*.whl \
 && rm -rf /tmp/dist \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin auditor \
 && mkdir -p /data \
 && chown auditor:auditor /data
# Не root: навіть якщо щось піде не так, процес не керує контейнером.
USER 10001
VOLUME ["/data"]
EXPOSE 8765
ENTRYPOINT ["audit"]
# --container дозволяє слухати 0.0.0.0 лише всередині контейнера (програма це перевіряє).
CMD ["ui", "--port", "8765", "--no-browser", "--container"]
