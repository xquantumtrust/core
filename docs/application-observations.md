# Observe an application request to its API

The Apache-2.0 Go package `github.com/xquantumtrust/core/packages/sdk/appmeasurement` observes the HTTPS connection that the calling application uses for its request. Use the application's usual HTTP client, trust store and URL. The package makes no separate network request.

```go
attempt := appmeasurement.Start(req)
res, err := client.Do(attempt.Request)
if err != nil { return err }
defer res.Body.Close()
record, err := attempt.Capture("booking-app", "availability", res)
if err != nil { return err }
return json.NewEncoder(output).Encode(record)
```

Save one JSON file before the change and one afterward. Use the same app identifier, operation identifier, method, API host, port and path both times. Capture a successful 2xx response over a fresh, fully verified TLS connection each time. An existing pooled connection or resumed TLS session is identified in the record and cannot establish a new comparison. Redirects and unverified connections cannot produce a capture. The application can still read the response body normally.

The record contains these identifiers, a method/path digest, HTTP status, connection reuse flags, certificate metadata, observation time, and the Core readiness score. A digest can disclose guessable paths. The request body, query, authorization headers and private keys are never collected. The record is an unsigned application observation and the identifiers are selected by its operator.
