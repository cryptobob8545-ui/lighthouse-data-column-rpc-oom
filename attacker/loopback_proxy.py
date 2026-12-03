#!/usr/bin/env python3
"""Small TCP relay used to keep the libp2p sender loopback-only."""

import argparse
import asyncio
import ipaddress
import socket
import sys


async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(64 * 1024):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


def permitted_backend(host: str) -> bool:
    address = ipaddress.ip_address(host)
    if address.version != 4:
        return False
    networks = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
    )
    return any(address in network for network in networks)


async def serve(
    listen_ip: str,
    listen_port: int,
    target_host: str,
    target_port: int,
    source_ip: str | None,
) -> None:
    async def handle(
        client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        target_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if source_ip is not None:
                target_socket.bind((source_ip, 0))
            target_socket.setblocking(False)
            await asyncio.get_running_loop().sock_connect(
                target_socket, (target_host, target_port)
            )
            target_reader, target_writer = await asyncio.open_connection(sock=target_socket)
            tasks = {
                asyncio.create_task(relay(client_reader, target_writer)),
                asyncio.create_task(relay(target_reader, client_writer)),
            }
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        except Exception as error:
            print(f"proxy error: {error}", file=sys.stderr, flush=True)
            client_writer.close()
            target_socket.close()

    server = await asyncio.start_server(
        handle, listen_ip, listen_port, family=socket.AF_INET
    )
    port = server.sockets[0].getsockname()[1]
    print(port, flush=True)
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen-ip", default="127.0.0.1")
    parser.add_argument("--listen-port", default=0, type=int)
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--target-port", required=True, type=int)
    parser.add_argument("--source-ip")
    args = parser.parse_args()
    listen_address = ipaddress.ip_address(args.listen_ip)
    if listen_address.version != 4 or not listen_address.is_loopback:
        parser.error("--listen-ip must be an IPv4 loopback address")
    if args.source_ip is not None:
        source_address = ipaddress.ip_address(args.source_ip)
        if source_address.version != 4 or not source_address.is_loopback:
            parser.error("--source-ip must be an IPv4 loopback address")
    if not permitted_backend(args.target_host):
        parser.error("--target-host must be loopback or RFC1918 IPv4")
    if not 0 <= args.listen_port <= 65535:
        parser.error("--listen-port must be in 0..65535")
    if not 1 <= args.target_port <= 65535:
        parser.error("--target-port must be in 1..65535")
    asyncio.run(
        serve(
            args.listen_ip,
            args.listen_port,
            args.target_host,
            args.target_port,
            args.source_ip,
        )
    )


if __name__ == "__main__":
    main()
