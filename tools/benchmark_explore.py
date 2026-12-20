import argparse
import time

import requests


def benchmark_explore_endpoints(urls):
    if not urls:
        raise ValueError("At least one endpoint URL is required")

    all_succeeded = True
    for url in urls:
        results = []
        print(f"\n{'=' * 50}")
        print(f"Testing {url}")
        print(f"{'=' * 50}")

        for i in range(5):
            try:
                start = time.perf_counter()
                response = requests.get(url, timeout=60)
                response.raise_for_status()
                if not 200 <= response.status_code < 300:
                    raise requests.HTTPError(
                        f"Unexpected HTTP status: {response.status_code}"
                    )
                elapsed = time.perf_counter() - start

                size = len(response.content)
                results.append((elapsed, size))
                print(
                    f"Request {i + 1:2d}: {elapsed:.3f}s | {size:,} bytes | HTTP {response.status_code}"
                )
            except requests.exceptions.Timeout:
                print(f"Request {i + 1:2d}: TIMEOUT (>60s)")
            except requests.exceptions.ConnectionError:
                print(f"Request {i + 1:2d}: CONNECTION REFUSED / UNREACHABLE")
            except requests.exceptions.RequestException as e:
                print(f"Request {i + 1:2d}: ERROR - {e}")

        all_succeeded = all_succeeded and len(results) == 5
        if results:
            times = [r[0] for r in results]
            sizes = [r[1] for r in results]
            print(f"\n{len(results)}/5 requests succeeded")
            print(f"Avg time: {sum(times) / len(times):.3f}s")
            print(f"Min time: {min(times):.3f}s | Max time: {max(times):.3f}s")
            print(f"Avg size: {sum(sizes) // len(sizes):,} bytes")
        else:
            print("\nAll 5 requests failed")

    return all_succeeded


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Benchmark explicitly supplied Explore API URLs."
    )
    parser.add_argument("urls", nargs="+", help="Full URLs of Explore API endpoints")
    args = parser.parse_args(argv)
    return 0 if benchmark_explore_endpoints(args.urls) else 1


if __name__ == "__main__":
    raise SystemExit(main())
