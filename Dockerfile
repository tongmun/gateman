FROM scratch
COPY artifacts/gateman /gateman
USER 65532:65532
ENTRYPOINT ["/gateman"]
