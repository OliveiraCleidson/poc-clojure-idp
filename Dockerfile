FROM clojure:temurin-21-tools-deps-1.12.0.1530@sha256:6c5d64a6d35d348ad0c155d49173c985bf5d79f5875ed539b92550d410f66938 AS build
ARG TARGETARCH
WORKDIR /opt/poc-idp
COPY deps.edn ./
RUN clojure -P
COPY src ./src
COPY resources ./resources
# O COPY preserva o modo do contexto: montado com umask 077, o usuário 10001 não leria estes arquivos.
# Só o que o processo lê; o dono continua root (--chown abaixo), sem escrita para o runtime.
RUN chmod 0644 deps.edn \
    && find src resources -type d -exec chmod 0755 {} + \
    && find src resources -type f -exec chmod 0644 {} +
RUN set -eu; \
    case "$TARGETARCH" in \
      arm64) native_arch=linux-aarch64 ;; \
      amd64) native_arch=linux-x86-64 ;; \
      *) echo "Unsupported target architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    mkdir -p /opt/poc-idp/native/jna /opt/poc-idp/native/argon2 /tmp/native-extract; \
    cd /tmp/native-extract; \
    jar xf /root/.m2/repository/net/java/dev/jna/jna/5.16.0/jna-5.16.0.jar "com/sun/jna/$native_arch/libjnidispatch.so"; \
    jar xf /root/.m2/repository/de/mkammerer/argon2-jvm/2.12/argon2-jvm-2.12.jar "$native_arch/libargon2.so"; \
    cp "com/sun/jna/$native_arch/libjnidispatch.so" /opt/poc-idp/native/jna/; \
    cp "$native_arch/libargon2.so" /opt/poc-idp/native/argon2/; \
    chmod 0444 /opt/poc-idp/native/jna/libjnidispatch.so /opt/poc-idp/native/argon2/libargon2.so; \
    chmod 0555 /opt/poc-idp/native /opt/poc-idp/native/jna /opt/poc-idp/native/argon2

FROM clojure:temurin-21-tools-deps-1.12.0.1530@sha256:6c5d64a6d35d348ad0c155d49173c985bf5d79f5875ed539b92550d410f66938
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin idp \
    && mkdir -p /opt/poc-idp /tmp/poc-idp-runtime \
    && chown -R 10001:10001 /tmp/poc-idp-runtime /home/idp
COPY --from=build --chown=0:0 /opt/poc-idp /opt/poc-idp
COPY --from=build --chown=10001:10001 /root/.m2 /home/idp/.m2
COPY --chown=0:0 docker/entrypoint.sh /usr/local/bin/poc-idp
RUN chmod 0555 /usr/local/bin/poc-idp
ENV HOME=/tmp/poc-idp-runtime/home
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/poc-idp"]
CMD ["serve"]
