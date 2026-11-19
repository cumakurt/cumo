# Finding evidence

The finding screen and web assessment report display the HTTP exchange attached to the finding before any related HTTP records. Related records can come from the same origin and path during baseline or follow-up collection. The JSON export identifies that relationship separately from the exchange in the finding.

New Cumo web findings require a valid, bounded exchange from their detector. A page policy finding uses the retained exchange of the same page and response status. Results whose exchange is unavailable remain in assessment and coverage records. Saved findings from earlier versions remain readable.

Standard web discovery preserves whether it used HEAD or a range GET. Header-based rules attach the exchange for the response they evaluated. Discovery evidence contains selected request and response headers. Its digest covers the captured response header block because discovery discards the body. Other detectors can retain a bounded redacted excerpt or a digest of the material they observed.

Nuclei results identify the template and the reported matcher or extractor outcome. Extraction counts are included when provided. The importer keeps the engine summary and omits the extracted values and raw traffic. Credential headers and sensitive values are excluded from newly retained exchanges.
