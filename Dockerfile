FROM scratch
COPY artifacts/gateman /gateman
COPY NOTICE /NOTICE
USER 65532:65532
ENTRYPOINT ["/gateman"]
