package protocol

const (
	KindHandshake uint8 = 0
	KindControl   uint8 = 1
	KindData      uint8 = 2
	KindSignReq   uint8 = 3
	KindSignResp  uint8 = 4
)
