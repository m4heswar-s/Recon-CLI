import argparse

parser = argparse.ArgumentParser(description="OSINT Tool")

parser.add_argument("domain_name", help="URL or domain name to be scanned")
parser.add_argument("-v", "--version", action="version", version="v1.0")

arguments = parser.parse_args()
print(arguments.domain_name)