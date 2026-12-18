# GoReleaser copies the prebuilt binaries into the build context as
# <platform>/decoyhttp, so this image never compiles Go code.
FROM gcr.io/distroless/static-debian12:nonroot

ARG TARGETPLATFORM
COPY $TARGETPLATFORM/decoyhttp /usr/bin/decoyhttp

USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/bin/decoyhttp"]
