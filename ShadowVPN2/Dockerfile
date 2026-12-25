# syntax=docker/dockerfile:1.20

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS ravendb-source
ARG RAVENDB_REVISION=2b692f492db3ebfbe1143433543dc107d176c357
WORKDIR /src/ravendb
RUN test -n "$RAVENDB_REVISION" \
    && git init . \
    && git remote add origin https://github.com/IlluminedProject/ravendb.git \
    && git fetch --depth=1 origin "$RAVENDB_REVISION" \
    && git checkout --detach FETCH_HEAD

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS ravendb-build
WORKDIR /src/ravendb
COPY --from=ravendb-source /src/ravendb .
RUN --mount=type=cache,id=shadowvpn2-ravendb-nuget,target=/root/.nuget/packages,sharing=locked \
    --mount=type=cache,id=shadowvpn2-ravendb-models,target=/src/ravendb/.cache,sharing=locked \
    dotnet publish src/Raven.Server/Raven.Server.csproj -c Release -r linux-x64 \
    --self-contained false -p:RavenEnableLocalEmbeddings=false -o /out/ravendb
RUN rm -f /out/ravendb/libzstd.win.* /out/ravendb/libzstd.mac.* /out/ravendb/libzstd.arm.* \
    /out/ravendb/alpine-librdkafka.so /out/ravendb/centos8-librdkafka.so

FROM golang:1.26.8-bookworm AS singbox-build
ARG SINGBOX_LX_REVISION=e50301a219264152422fc082156a06ff2a1655b7
WORKDIR /src/sing-box-lx
RUN git init . \
    && git remote add origin https://github.com/IlluminedProject/sing-box-lx.git \
    && git fetch --depth=1 origin "$SINGBOX_LX_REVISION" \
    && git checkout --detach FETCH_HEAD \
    && git submodule update --init --depth=1
# Keep the upstream lx tag set; require the features used by the router runtime API.
RUN --mount=type=cache,id=shadowvpn2-singbox-mod,target=/go/pkg/mod \
    --mount=type=cache,id=shadowvpn2-singbox-build,target=/root/.cache/go-build \
    make -s -f Makefile.lx lx-print-tags | tr ',' '\n' | grep -Fx with_lx_failover \
    && CGO_ENABLED=0 make -f Makefile.lx lx-build LX_OUTPUT=/out/sing-box \
    && cp "$(go list -m -f '{{.Dir}}' github.com/sagernet/cronet-go/lib/linux_amd64)/libcronet.so" /out/libcronet.so

FROM golang:1.26.8-bookworm AS warpscout-build
ARG WARPSCOUT_REVISION=2ffee8fe30466cd08e3e4a840df8b4252ef9b287
WORKDIR /src/warpscout
RUN git init . \
    && git remote add origin https://github.com/vernette/warpscout.git \
    && git fetch --depth=1 origin "$WARPSCOUT_REVISION" \
    && git checkout --detach FETCH_HEAD
RUN --mount=type=cache,id=shadowvpn2-warpscout-mod,target=/go/pkg/mod \
    --mount=type=cache,id=shadowvpn2-warpscout-build,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -o /out/warpscout .

FROM mcr.microsoft.com/dotnet/aspnet:10.0.12 AS runtime-dependencies
USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    libcap2-bin \
    iproute2 \
    iptables \
    gosu \
    && rm -rf /var/lib/apt/lists/*

FROM runtime-dependencies AS binaries
COPY --chmod=755 --from=singbox-build /out/sing-box /usr/local/bin/sing-box

FROM runtime-dependencies AS runtime-base
COPY --chown=1654:1654 --from=ravendb-build /out/ravendb /opt/ravendb
COPY --chmod=755 docker/shadowvpn2-entrypoint.sh /usr/local/bin/shadowvpn2-entrypoint

# Install the pinned sing-box-lx build with AWG support.
COPY --from=binaries /usr/local/bin/sing-box /usr/local/bin/sing-box
RUN setcap cap_net_admin,cap_net_raw,cap_net_bind_service=+ep /usr/local/bin/sing-box
COPY --from=singbox-build /out/libcronet.so /usr/local/bin/libcronet.so
COPY --chmod=755 --from=warpscout-build /out/warpscout /usr/local/bin/warpscout

COPY --chmod=755 tools/free-turn-proxy /usr/local/bin/free-turn-proxy

# Ensure Data directory exists and has correct permissions for volumes
RUN install -d -o $APP_UID -g $APP_UID /data

USER $APP_UID
WORKDIR /app
EXPOSE 8080

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG BUILD_CONFIGURATION=Release
WORKDIR /src
COPY --parents */*.csproj ./
COPY ["Directory.Packages.props", "."]
COPY ["docker-compose.ghcr.yml", "."]
RUN --mount=type=cache,id=shadowvpn2-nuget,target=/root/.nuget/packages \
    dotnet restore "ShadowVPN2/ShadowVPN2.csproj" -r linux-x64
COPY . .
WORKDIR "/src/ShadowVPN2"
RUN --mount=type=cache,id=shadowvpn2-nuget,target=/root/.nuget/packages \
    dotnet restore "./ShadowVPN2.csproj" -r linux-x64 \
    && dotnet build "./ShadowVPN2.csproj" -c $BUILD_CONFIGURATION -r linux-x64 --self-contained false --no-restore

FROM runtime-base AS runtime

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS development
USER root
COPY --from=runtime-base /usr/local/bin/sing-box /usr/local/bin/sing-box
COPY --from=runtime-base /usr/local/bin/warpscout /usr/local/bin/warpscout
COPY --from=runtime-base /usr/local/bin/libcronet.so /usr/local/bin/libcronet.so
COPY --from=runtime-base /usr/local/bin/free-turn-proxy /usr/local/bin/free-turn-proxy
COPY --from=runtime-base /usr/local/bin/shadowvpn2-entrypoint /usr/local/bin/shadowvpn2-entrypoint
COPY --chown=1654:1654 --from=ravendb-build /out/ravendb /opt/ravendb
RUN apt-get update && apt-get install -y --no-install-recommends \
    libcap2-bin iproute2 iptables \
    gosu \
    && rm -rf /var/lib/apt/lists/* \
    && setcap cap_net_admin,cap_net_raw,cap_net_bind_service=+ep /usr/local/bin/sing-box
RUN mkdir -p /data && chmod o+x /root
WORKDIR /src/ShadowVPN2
ENTRYPOINT ["/usr/local/bin/shadowvpn2-entrypoint"]


FROM development AS debug
ARG BUILD_CONFIGURATION=Debug
WORKDIR /src
COPY --parents */*.csproj ./
COPY ["Directory.Packages.props", "."]
RUN --mount=type=cache,id=shadowvpn2-debug-nuget,target=/root/.nuget/packages \
    dotnet restore "ShadowVPN2/ShadowVPN2.csproj"
COPY . .
RUN --mount=type=cache,id=shadowvpn2-debug-nuget,target=/root/.nuget/packages \
    dotnet restore "ShadowVPN2/ShadowVPN2.csproj" \
    && dotnet build "ShadowVPN2/ShadowVPN2.csproj" -c $BUILD_CONFIGURATION --no-restore \
    && mkdir -p /opt/aspnet-internal-assets \
    && cp -a /root/.nuget/packages/microsoft.aspnetcore.app.internal.assets/. /opt/aspnet-internal-assets/ \
    && chmod o+x /root
RUN mkdir -p /root/.nuget/packages/microsoft.aspnetcore.app.internal.assets \
    && cp -a /opt/aspnet-internal-assets/. /root/.nuget/packages/microsoft.aspnetcore.app.internal.assets/
WORKDIR /src/ShadowVPN2
CMD ["dotnet", "/src/ShadowVPN2/bin/Debug/net10.0/ShadowVPN2.dll"]

FROM development AS hotreload
CMD ["dotnet", "watch", "run", "--no-launch-profile", "--project", "/src/ShadowVPN2/ShadowVPN2.csproj"]

FROM build AS publish
ARG BUILD_CONFIGURATION=Release
RUN --mount=type=cache,id=shadowvpn2-nuget,target=/root/.nuget/packages \
    dotnet restore "./ShadowVPN2.csproj" -r linux-x64 \
    && dotnet publish "./ShadowVPN2.csproj" -c $BUILD_CONFIGURATION -r linux-x64 --self-contained false -o /app/publish \
    --no-restore --no-build /p:UseAppHost=false

FROM runtime-base AS final
WORKDIR /app
COPY --chown=1654:1654 --from=publish /app/publish .
ENV SHADOWVPN_DATA_DIR=/data
VOLUME ["/data"]

USER root

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -f https://localhost:8080/api/node/status || exit 1

ENTRYPOINT ["/usr/local/bin/shadowvpn2-entrypoint"]
CMD ["dotnet", "ShadowVPN2.dll"]
