package kafka

import (
	"fmt"
)

// Version ranges this client can speak (all non-flexible encodings).
var clientVersions = map[int16][2]int16{
	apiProduce:          {3, 8},
	apiMetadata:         {1, 8},
	apiSaslHandshake:    {1, 1},
	apiSaslAuthenticate: {0, 1},
}

// Error is a Kafka protocol error code.
type Error int16

// Error codes the producer reasons about (https://kafka.apache.org/protocol#protocol_error_codes).
const (
	errNone                       Error = 0
	ErrCorruptMessage             Error = 2
	ErrUnknownTopicOrPartition    Error = 3
	ErrLeaderNotAvailable         Error = 5
	ErrNotLeaderOrFollower        Error = 6
	ErrRequestTimedOut            Error = 7
	ErrBrokerNotAvailable         Error = 8
	ErrReplicaNotAvailable        Error = 9
	ErrMessageTooLarge            Error = 10
	ErrNetworkException           Error = 13
	ErrInvalidTopic               Error = 17
	ErrRecordListTooLarge         Error = 18
	ErrNotEnoughReplicas          Error = 19
	ErrNotEnoughReplicasAfterApp  Error = 20
	ErrInvalidRequiredAcks        Error = 21
	ErrTopicAuthorizationFailed   Error = 29
	ErrClusterAuthorizationFailed Error = 31
	ErrUnsupportedSaslMechanism   Error = 33
	ErrIllegalSaslState           Error = 34
	ErrUnsupportedVersion         Error = 35
	ErrKafkaStorageError          Error = 56
	ErrSaslAuthenticationFailed   Error = 58
	ErrFencedLeaderEpoch          Error = 74
	ErrUnknownLeaderEpoch         Error = 75
	ErrUnsupportedCompressionType Error = 76
	ErrInvalidRecord              Error = 87
)

var errNames = map[Error]string{
	-1: "UNKNOWN_SERVER_ERROR", 1: "OFFSET_OUT_OF_RANGE", 2: "CORRUPT_MESSAGE", 3: "UNKNOWN_TOPIC_OR_PARTITION",
	4: "INVALID_FETCH_SIZE", 5: "LEADER_NOT_AVAILABLE", 6: "NOT_LEADER_OR_FOLLOWER", 7: "REQUEST_TIMED_OUT",
	8: "BROKER_NOT_AVAILABLE", 9: "REPLICA_NOT_AVAILABLE", 10: "MESSAGE_TOO_LARGE", 13: "NETWORK_EXCEPTION",
	17: "INVALID_TOPIC_EXCEPTION", 18: "RECORD_LIST_TOO_LARGE", 19: "NOT_ENOUGH_REPLICAS",
	20: "NOT_ENOUGH_REPLICAS_AFTER_APPEND", 21: "INVALID_REQUIRED_ACKS", 29: "TOPIC_AUTHORIZATION_FAILED",
	31: "CLUSTER_AUTHORIZATION_FAILED", 33: "UNSUPPORTED_SASL_MECHANISM", 34: "ILLEGAL_SASL_STATE",
	35: "UNSUPPORTED_VERSION", 42: "INVALID_REQUEST", 43: "UNSUPPORTED_FOR_MESSAGE_FORMAT",
	56: "KAFKA_STORAGE_ERROR", 58: "SASL_AUTHENTICATION_FAILED", 72: "LISTENER_NOT_FOUND",
	74: "FENCED_LEADER_EPOCH", 75: "UNKNOWN_LEADER_EPOCH", 76: "UNSUPPORTED_COMPRESSION_TYPE", 87: "INVALID_RECORD",
	89: "THROTTLING_QUOTA_EXCEEDED",
}

func (e Error) Error() string {
	if n, ok := errNames[e]; ok {
		return fmt.Sprintf("kafka: %s (%d)", n, int16(e))
	}
	return fmt.Sprintf("kafka: error code %d", int16(e))
}

// Retriable reports whether a produce (or metadata) error is expected to go away after a metadata refresh or
// some time. Retrying NOT_ENOUGH_REPLICAS_AFTER_APPEND and REQUEST_TIMED_OUT can duplicate records: the batch
// may already be in the leader's log. That is the at-least-once contract of this producer.
func (e Error) Retriable() bool {
	switch e {
	case ErrCorruptMessage, ErrUnknownTopicOrPartition, ErrLeaderNotAvailable, ErrNotLeaderOrFollower,
		ErrRequestTimedOut, ErrBrokerNotAvailable, ErrReplicaNotAvailable, ErrNetworkException,
		ErrNotEnoughReplicas, ErrNotEnoughReplicasAfterApp, ErrKafkaStorageError, ErrFencedLeaderEpoch,
		ErrUnknownLeaderEpoch, 72, 89:
		return true
	}
	return false
}

// staleMetadata reports whether the error means the client's view of leaders is out of date.
func (e Error) staleMetadata() bool {
	switch e {
	case ErrUnknownTopicOrPartition, ErrLeaderNotAvailable, ErrNotLeaderOrFollower, ErrBrokerNotAvailable,
		ErrReplicaNotAvailable, ErrNetworkException, ErrKafkaStorageError, ErrFencedLeaderEpoch,
		ErrUnknownLeaderEpoch, 72:
		return true
	}
	return false
}

// encodeRequest frames a request: size, header v1 (api key, version, correlation id, client id) and body.
func encodeRequest(api, version int16, correlation int32, clientID string, body []byte) []byte {
	w := &buf{b: make([]byte, 4, 4+10+len(clientID)+len(body))}
	w.int16(api)
	w.int16(version)
	w.int32(correlation)
	w.str(clientID)
	w.b = append(w.b, body...)
	n := len(w.b) - 4
	w.b[0], w.b[1], w.b[2], w.b[3] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
	return w.b
}

// ---- ApiVersions v0 ----

type apiRange struct{ min, max int16 }

func parseApiVersions(body []byte) (map[int16]apiRange, error) {
	r := &rd{b: body}
	if code := Error(r.int16()); r.err == nil && code != errNone {
		return nil, code
	}
	n := r.arrayLen(6)
	out := make(map[int16]apiRange, n)
	for i := 0; i < n; i++ {
		key := r.int16()
		out[key] = apiRange{r.int16(), r.int16()}
	}
	if r.err != nil {
		return nil, r.err
	}
	return out, nil
}

// pickVersion chooses the highest version both sides speak.
func pickVersion(broker map[int16]apiRange, api int16) (int16, error) {
	mine := clientVersions[api]
	theirs, ok := broker[api]
	if !ok {
		return 0, fmt.Errorf("kafka: broker does not offer API %d", api)
	}
	v := min(mine[1], theirs.max)
	if v < mine[0] || v < theirs.min {
		return 0, fmt.Errorf("kafka: no common version for API %d (client %d–%d, broker %d–%d)", api, mine[0], mine[1], theirs.min, theirs.max)
	}
	return v, nil
}

// ---- Metadata v1–v8 ----

func encodeMetadataRequest(version int16, topic string) []byte {
	w := &buf{}
	w.int32(1)
	w.str(topic)
	if version >= 4 {
		w.bool(true) // allow_auto_topic_creation: whether the topic is really created is the broker's policy
	}
	if version >= 8 {
		w.bool(false) // include_cluster_authorized_operations
		w.bool(false) // include_topic_authorized_operations
	}
	return w.b
}

type brokerInfo struct {
	id   int32
	host string
	port int32
}

type partitionInfo struct {
	id     int32
	leader int32
	err    Error
}

type metadata struct {
	brokers    []brokerInfo
	topicErr   Error
	found      bool
	partitions []partitionInfo
}

func parseMetadata(version int16, body []byte, topic string) (*metadata, error) {
	r := &rd{b: body}
	if version >= 3 {
		_ = r.int32() // throttle_time_ms
	}
	md := &metadata{}
	nb := r.arrayLen(10)
	for i := 0; i < nb; i++ {
		b := brokerInfo{id: r.int32(), host: r.str(), port: r.int32()}
		_ = r.str() // rack (nullable)
		md.brokers = append(md.brokers, b)
	}
	if version >= 2 {
		_ = r.str() // cluster_id (nullable)
	}
	_ = r.int32() // controller_id
	nt := r.arrayLen(9)
	for i := 0; i < nt; i++ {
		terr := Error(r.int16())
		name := r.str()
		_ = r.bool() // is_internal
		np := r.arrayLen(18)
		parts := make([]partitionInfo, 0, np)
		for j := 0; j < np; j++ {
			p := partitionInfo{err: Error(r.int16()), id: r.int32(), leader: r.int32()}
			if version >= 7 {
				_ = r.int32() // leader_epoch
			}
			for k, n := 0, r.arrayLen(4); k < n; k++ { // replica_nodes
				_ = r.int32()
			}
			for k, n := 0, r.arrayLen(4); k < n; k++ { // isr_nodes
				_ = r.int32()
			}
			if version >= 5 {
				for k, n := 0, r.arrayLen(4); k < n; k++ { // offline_replicas
					_ = r.int32()
				}
			}
			parts = append(parts, p)
		}
		if version >= 8 {
			_ = r.int32() // topic_authorized_operations
		}
		if name == topic {
			md.found, md.topicErr, md.partitions = true, terr, parts
		}
	}
	if version >= 8 {
		_ = r.int32() // cluster_authorized_operations
	}
	if r.err != nil {
		return nil, r.err
	}
	return md, nil
}

// ---- Produce v3–v8 ----

type partitionBatch struct {
	partition int32
	records   []byte // one encoded record batch
}

func encodeProduceRequest(acks int16, timeoutMs int32, topic string, parts []partitionBatch) []byte {
	size := 32 + len(topic)
	for i := range parts {
		size += 8 + len(parts[i].records)
	}
	w := &buf{b: make([]byte, 0, size)}
	w.nullStr(nil) // transactional_id
	w.int16(acks)
	w.int32(timeoutMs)
	w.int32(1)
	w.str(topic)
	w.int32(int32(len(parts)))
	for i := range parts {
		w.int32(parts[i].partition)
		w.bytes(parts[i].records)
	}
	return w.b
}

type produceResult struct {
	partition  int32
	err        Error
	baseOffset int64
	message    string
}

func parseProduceResponse(version int16, body []byte, topic string) (results []produceResult, throttleMs int32, err error) {
	r := &rd{b: body}
	nt := r.arrayLen(6)
	for i := 0; i < nt; i++ {
		name := r.str()
		np := r.arrayLen(14)
		for j := 0; j < np; j++ {
			res := produceResult{partition: r.int32(), err: Error(r.int16()), baseOffset: r.int64()}
			_ = r.int64() // log_append_time_ms (v2+)
			if version >= 5 {
				_ = r.int64() // log_start_offset
			}
			if version >= 8 {
				for k, n := 0, r.arrayLen(6); k < n; k++ { // record_errors
					_ = r.int32()
					_ = r.str()
				}
				res.message = r.str()
			}
			if name == topic {
				results = append(results, res)
			}
		}
	}
	throttleMs = r.int32()
	if r.err != nil {
		return nil, 0, r.err
	}
	return results, throttleMs, nil
}

// ---- SASL ----

func encodeSaslHandshake(mechanism string) []byte {
	w := &buf{}
	w.str(mechanism)
	return w.b
}

func parseSaslHandshake(body []byte) (Error, []string, error) {
	r := &rd{b: body}
	code := Error(r.int16())
	n := r.arrayLen(2)
	mechs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		mechs = append(mechs, r.str())
	}
	return code, mechs, r.err
}

func encodeSaslAuthenticate(token []byte) []byte {
	w := &buf{}
	w.bytes(token)
	return w.b
}

func parseSaslAuthenticate(version int16, body []byte) (Error, string, []byte, error) {
	r := &rd{b: body}
	code := Error(r.int16())
	msg := r.str()
	token := r.bytes()
	if version >= 1 {
		_ = r.int64() // session_lifetime_ms: re-authentication (KIP-368) is not implemented; the broker closes
		// the connection when the session expires and the producer reconnects.
	}
	return code, msg, token, r.err
}
