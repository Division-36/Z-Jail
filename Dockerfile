FROM gcc:13-bookworm AS build
WORKDIR /src
COPY . .
RUN make
# The binary is static-PIE, so the runtime image needs nothing else.
FROM scratch
COPY --from=build /src/z_jail /z_jail
ENTRYPOINT ["/z_jail"]
