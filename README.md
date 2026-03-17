# Log Analyzer

This project analyzes web server access logs and converts raw log data into a structured traffic report.

The program parses each log line to extract key request details, including client IP address, timestamp, HTTP method, endpoint, status code, and response size. It then processes the collected data to produce a summary of system usage and request behavior.

The analysis includes:

- total request volume
- number of unique visitors by IP
- most requested endpoints
- distribution of HTTP status codes
- total transferred response data
- detection of IP addresses with repeated failed requests
- optional export of results as JSON

The purpose of the project is to make server logs easier to understand by highlighting usage patterns, error trends, and suspicious request activity.