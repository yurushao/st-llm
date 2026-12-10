package observe

// GenAIOperation / GenAIProvider expose the semantic-convention mappings to the request path, so child spans
// recorded there use the same names as the spans built from log rows.
func GenAIOperation(endpoint string) string { return genAIOperation(endpoint) }
func GenAIProvider(provider string) string  { return genAIProvider(provider) }
