from dotenv import load_dotenv
import httpx

import argparse
import socket
import asyncio
import os


async def send_request(client, url):
    result = await client.get(url)
    result.raise_for_status()
    return result.json()


async def main():
    parser = argparse.ArgumentParser(description="OSINT Tool")

    parser.add_argument("domain_name", help="domain name to be scanned")
    parser.add_argument("-v", "--version", action="version", version="v1.0")

    arguments = parser.parse_args()
    domain_name = arguments.domain_name
    ip4_address = socket.gethostbyname(domain_name)  # here can raise erro like getaddrinfo failed

    load_dotenv()
    urls = [
        f"https://api.ipinfo.io/lite/{ip4_address}?token={os.getenv("IPINFO_TOKEN")}"
    ]

    async with httpx.AsyncClient() as client:
        async with asyncio.TaskGroup() as tg:
            task = [tg.create_task(send_request(client,url)) for url in urls]

    for t in task:
        print(t.result())


if __name__ == "__main__":
    asyncio.run(main())