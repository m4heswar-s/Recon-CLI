# Recon CLI

A command-line tool in Python that looks up public IP and domain information from external sources, validates responses, caches results locally, and prints a readable summary.

## Status
Work in progress — building v1 step by step by writing and refactoring the code manually.

## Planned Features
- Query public lookup and threat-intelligence APIs for an IP or domain
- Validate API payloads with structured models
- Cache recent lookups locally to avoid repeated requests
- Display results cleanly in the terminal and export to JSON or CSV

## Setup
1. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate