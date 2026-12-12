# DCP capacity: 100 requests in flight at every moment

Each store alone in its own process over TLS 1.3, pinned to its cores with GOMAXPROCS to match; the load from another process on other cores; 100 workers released together behind one barrier, each sending its next request the moment the last is answered; 10 s measured after 2 s of warm-up. Each cell: requests a second · p50 / p99 ms · the store's CPU per request · errors. Wave: 100 requests released at the same instant, until the last is answered (median of 20).

## The store on 1 core(s)

| | Product lookup | Order status | Create checkout (2 lines) | Memory at the end | Nonces kept |
|---|---|---|---|---|---|
| DCP (tickets) | 19638/s · 5.10 / 11.37 ms · 51 µs · 0 · wave 5.8 ms | 14720/s · 6.73 / 15.86 ms · 68 µs · 0 · wave 7.2 ms | 15471/s · 6.09 / 17.76 ms · 65 µs · 0 · wave 6.5 ms | 104 MB | 185497 |
| MCP (official Go SDK) | 9661/s · 9.91 / 20.81 ms · 103 µs · 0 · wave 12.9 ms | 7839/s · 12.54 / 24.82 ms · 127 µs · 0 · wave 12.0 ms | 5845/s · 16.34 / 42.54 ms · 171 µs · 0 · wave 14.1 ms | 92 MB | 0 |
| UCP REST signed | 7495/s · 13.29 / 26.67 ms · 133 µs · 0 · wave 13.4 ms | 7760/s · 12.85 / 25.25 ms · 129 µs · 0 · wave 13.2 ms | 6740/s · 14.62 / 33.22 ms · 148 µs · 0 · wave 14.9 ms | 350 MB | 0 |

