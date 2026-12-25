FROM scratch
COPY artifacts/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY artifacts/gateman /gateman
COPY NOTICE /NOTICE
USER 65532:65532
ENTRYPOINT ["/gateman"]
