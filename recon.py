from dotenv import load_dotenv
import httpx
from rich.console import Console
from rich.panel import Panel
from rich.align import Align
from rich.progress_bar import ProgressBar
from rich import box

import argparse
import socket
import asyncio
import os


async def send_request(client, url, params, headers):
    result = await client.get(url, params=params, headers=headers, timeout=5.0)
    result.raise_for_status()
    return result.json()

def render_report(task, ip, domain):
    result = [t.result() for t in task]

    heading_txt = f"[bold][magenta]RECON REPORT[/magenta]: [cyan]{domain}[/cyan] --> [bright_white]{ip}[/bright_white][/bold]"
    report_heading = Panel(
        Align.center(heading_txt),
        border_style="white",
        box=box.DOUBLE,
        padding=0,
        width=95
    )
    bar = ProgressBar(total=100, completed=result[1]['data']['abuseConfidenceScore'], width=20)
    console = Console()
    console.print(report_heading)
    console.print(f"[bold][red underline]NETWORK & GEO[/red underline] >>[/bold]")
    console.print(f"🔹 [bold]ASN / Org[/bold] → {result[0]['asn']} ({result[0]['as_name']})")
    console.print(f"🔹 [bold]Location[/bold] → {result[0]['country']} ({result[0]['country_code']})")
    console.print(f"🔹 [bold]Usage[/bold] → {result[1]['data']['usageType']}")
    console.print(f"🔹 [bold]ISP / Dom[/bold] → {result[0]['as_name']} ({result[0]['as_domain']})")
    console.print()    
    console.print(f"[bold][red underline]REPUTATION & THREATS[/red underline] >>[/bold]")
    console.print(f"🔹 [bold]Abuse Score[/bold] → ",end="")
    console.print(bar)
    console.print(f" {result[1]['data']['abuseConfidenceScore']} %")
    console.print(f"🔹 [bold]VT Stats[/bold] → {result[2]["data"]["attributes"]["last_analysis_stats"]["malicious"]} malicious | {result[2]["data"]["attributes"]["last_analysis_stats"]["suspicious"]} suspicious | {result[2]["data"]["attributes"]["last_analysis_stats"]["harmless"]} harmless")
    console.print(f"🔹 [bold]VT Rep[/bold] → +{result[2]['data']['attributes']["reputation"]}")
    console.print(f"🔹 [bold]Tor[/bold] → {"Yes" if result[1]['data']['isTor'] else "No"}")
    console.print(f"🔹 [bold]Reports[/bold] → {result[1]['data']['totalReports']} (last: {result[1]['data']['lastReportedAt'][:10]})")
    console.print()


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

    render_report(task, ip4_address, domain_name)


if __name__ == "__main__":
    asyncio.run(main())