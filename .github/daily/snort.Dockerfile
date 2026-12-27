# Upgrade the image, APK lock and snort.VERSION together; see docs/daily.md.
FROM alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
COPY snort-apks.sha256 /tmp/snort-apks.sha256
RUN cd /tmp \
    && while read -r checksum package; do \
         wget -q "https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64/$package" || exit 1; \
       done < snort-apks.sha256 \
    && sha256sum -c snort-apks.sha256 \
    && apk add --no-network /tmp/*.apk \
    && rm /tmp/*.apk /tmp/snort-apks.sha256
ENTRYPOINT ["snort"]
