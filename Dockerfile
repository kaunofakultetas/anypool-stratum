FROM python:3.13.1-alpine

# Set terminal width for better display in Docker logs
ENV COLUMNS=120
ENV LINES=50


WORKDIR /app



# Build dependencies
RUN apk add --no-cache --virtual .build-deps \
        gcc g++ musl-dev python3-dev openssl-dev linux-headers


# Python dependencies
RUN pip install --no-cache-dir      \
    "aiohttp==3.12.15"              \
    "scrypt==0.9.4"                 \
    "pyboxen==1.3.0"                \
    "py-cryptonight==1.0.0"      && \
    apk del .build-deps


ARG ANYPOOL_RELEASE=dev
ENV ANYPOOL_RELEASE=${ANYPOOL_RELEASE}


COPY . .
CMD ["python", "-u", "main.py"]
