FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS build
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --target=/packages -r requirements.txt

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN pip uninstall -y pip && mkdir /data && chown 10001:10001 /data
WORKDIR /srv
COPY --from=build /packages /packages
COPY notes notes
ENV PYTHONPATH=/packages PYTHONDONTWRITEBYTECODE=1 DATABASE=/data/notes.db TOKEN_FILE=/run/secrets/tokens.json
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "waitress", "--listen=0.0.0.0:8000", "--ident=", "--call", "notes.api:create_app"]
