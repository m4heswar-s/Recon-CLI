from dotenv import load_dotenv
import httpx

import argparse
import socket
import asyncio
import os


async def send_request(client, url, params, headers):
    result = await client.get(url, params=params, headers=headers, timeout=5.0)
    result.raise_for_status()
    return result.json()


async def main():
    parser = argparse.ArgumentParser(description="OSINT Tool")

    parser.add_argument("domain_name", help="domain name to be scanned")
    parser.add_argument("-v", "--version", action="version", version="v1.0")

    arguments = parser.parse_args()
    domain_name = arguments.domain_name
    try:
        ip4_address = socket.gethostbyname(domain_name)
    except socket.gaierror as e:
        print(f"Could not resolve '{domain_name}': {e}")

    load_dotenv()
    request_details = [
        {
            "url": f"https://api.ipinfo.io/lite/{ip4_address}",
            "params": None,
            "headers": {
                "Accept": "application/json",
                "Authorization": f"Bearer {os.getenv('IPINFO_TOKEN')}"
            }
        },
        {
            "url": "https://api.abuseipdb.com/api/v2/check",
            "params": {
                "ipAddress": ip4_address,
                "maxAgeInDays": "90"
            },
            "headers": {
                "Accept": "application/json",
                "Key": os.getenv('ABUSEIPDB_API_KEY')
            }
        },
        {
            "url": f"https://www.virustotal.com/api/v3/domains/{domain_name}",
            "params": None,
            "headers": {
                "accept": "application/json",
                "x-apikey": os.getenv('VIRUSTOTAL_API_KEY')
            }
        }
    ]

    async with httpx.AsyncClient() as client:
        async with asyncio.TaskGroup() as tg:
            task = []
            for request_detail in request_details:
                url =  request_detail["url"]
                params = request_detail["params"]
                headers = request_detail["headers"]
                task.append(tg.create_task(send_request(client, url, params, headers)))

    for t in task:
        print(t.result())
        print("\n")


if __name__ == "__main__":
    asyncio.run(main())