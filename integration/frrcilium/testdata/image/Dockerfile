FROM alpine:3.22
RUN apk add --no-cache iproute2 iputils curl tcpdump conntrack-tools iptables nftables bash python3
COPY p2p-vpn /usr/local/bin/p2p-vpn
ENTRYPOINT ["/usr/local/bin/p2p-vpn"]
