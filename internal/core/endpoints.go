package core

// Endpoints added after the first set in types.go.
const (
	EndpointRealtime        = "realtime"         // /v1/realtime (WebSocket), /v1/realtime/client_secrets, /v1/realtime/calls
	EndpointGenerateContent = "generate_content" // Google-native /v1beta/models/{model}:generateContent | :streamGenerateContent
)

// ModeRealtime marks a deployment that only serves the Realtime API.
const ModeRealtime = "realtime"
