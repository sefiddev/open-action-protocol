# DCP JSON Schemas

JSON Schemas (draft 2020-12) for DCP's shared types (spec §6.1 and §9.3, decision 0256): the envelope's reason, `total@1`, `message@1`, `media@1`, `policy@1`, `delivery-options@1`, `quote@1`, `consent@1`, `attribution` and `answer@1`. Every schema allows fields it does not know (§11.1: additive changes never break a reader).

`examples/` holds documents that must pass (`<schema>.<n>.json`) and documents that must fail (`<schema>.bad.<n>.json`). `go/oa/schema_test.go` checks them all, and checks that every JSON block of `dcp-1.0.md` is valid JSON that DCP's strict reading accepts (§4.6), and that the envelope examples match `envelope.json`. The spec and the code cannot drift apart without a test failing.
