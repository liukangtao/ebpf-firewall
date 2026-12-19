package pb

//go:generate protoc -I../../api --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative ../../api/firewall/v1/firewall.proto
