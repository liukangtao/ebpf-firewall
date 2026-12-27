package server

import (
	"context"
	"errors"
	"io"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/model"
	firewallv1 "ebpf-firewall/internal/pb/firewall/v1"
	"ebpf-firewall/internal/tc"
)

const streamChunkSize = 512

// FirewallServer 实现 gRPC firewall.v1.FirewallService 服务端。
type FirewallServer struct {
	firewallv1.UnimplementedFirewallServiceServer
	eng *engine.Engine
}

// NewGRPCServer 创建并注册好 FirewallService 的 gRPC 服务端实例。
func NewGRPCServer(eng *engine.Engine, opts ...grpc.ServerOption) *grpc.Server {
	srv := grpc.NewServer(opts...)
	firewallv1.RegisterFirewallServiceServer(srv, &FirewallServer{eng: eng})
	return srv
}

func (s *FirewallServer) GetStatus(ctx context.Context, _ *firewallv1.GetStatusRequest) (*firewallv1.GetStatusResponse, error) {
	st, err := s.eng.GetStatus(ctx)
	if err != nil {
		return nil, toGRPCError(err)
	}

	nics := make([]*firewallv1.NicInfo, 0, len(st.Nics))
	for _, n := range st.Nics {
		nics = append(nics, nicToProto(n))
	}
	usages := make([]*firewallv1.MapUsage, 0, len(st.MapUsages))
	for _, u := range st.MapUsages {
		usages = append(usages, &firewallv1.MapUsage{
			Name:     u.Name,
			Used:     u.Used,
			Capacity: u.Capacity,
		})
	}

	return &firewallv1.GetStatusResponse{
		Ready:           st.Ready,
		Version:         st.Version,
		StartedAtUnixNs: st.StartedAtUnixNs,
		Nics:            nics,
		MapUsages:       usages,
	}, nil
}

func (s *FirewallServer) AttachNic(ctx context.Context, req *firewallv1.AttachNicRequest) (*firewallv1.AttachNicResponse, error) {
	if req == nil || req.Ifindex == 0 {
		return nil, status.Error(codes.InvalidArgument, "ifindex must be > 0")
	}

	mode := model.ModeSetup
	if req.Mode != firewallv1.NicMode_NIC_MODE_UNSPECIFIED {
		m, err := model.NicModeFromProto(req.Mode)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		mode = m
	}

	summary, err := s.eng.AttachNicWithOptions(ctx, req.Ifindex, mode, req.SwapDirection)
	if err != nil {
		return nil, toGRPCError(err)
	}
	return &firewallv1.AttachNicResponse{Nic: nicToProto(summary)}, nil
}

func (s *FirewallServer) DetachNic(ctx context.Context, req *firewallv1.DetachNicRequest) (*firewallv1.DetachNicResponse, error) {
	if req == nil || req.Ifindex == 0 {
		return nil, status.Error(codes.InvalidArgument, "ifindex must be > 0")
	}
	if err := s.eng.DetachNic(ctx, req.Ifindex); err != nil {
		return nil, toGRPCError(err)
	}
	return &firewallv1.DetachNicResponse{}, nil
}

func (s *FirewallServer) SetNicMode(ctx context.Context, req *firewallv1.SetNicModeRequest) (*firewallv1.SetNicModeResponse, error) {
	if req == nil || req.Ifindex == 0 {
		return nil, status.Error(codes.InvalidArgument, "ifindex must be > 0")
	}
	mode, err := model.NicModeFromProto(req.Mode)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	summary, err := s.eng.SetNicMode(ctx, req.Ifindex, mode)
	if err != nil {
		return nil, toGRPCError(err)
	}
	return &firewallv1.SetNicModeResponse{Nic: nicToProto(summary)}, nil
}

func (s *FirewallServer) BatchApplyRules(stream firewallv1.FirewallService_BatchApplyRulesServer) error {
	var streamIfindex uint32
	var committed bool
	pendingUpserts := make(map[uint64]model.Rule)
	pendingDeletes := make(map[uint64]struct{})

	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return toGRPCError(err)
		}
		if committed {
			return status.Error(codes.InvalidArgument, "unexpected frame received after commit=true")
		}

		if req.Ifindex == 0 {
			return status.Error(codes.InvalidArgument, "ifindex must be > 0")
		}
		if streamIfindex == 0 {
			streamIfindex = req.Ifindex
		} else if req.Ifindex != streamIfindex {
			return status.Errorf(codes.InvalidArgument, "inconsistent stream ifindex %d != %d", req.Ifindex, streamIfindex)
		}

		for _, pr := range req.UpsertRules {
			r, err := model.RuleFromProto(pr, streamIfindex)
			if err != nil {
				return status.Error(codes.InvalidArgument, err.Error())
			}
			delete(pendingDeletes, r.RuleID)
			pendingUpserts[r.RuleID] = r
		}
		for _, id := range req.DeleteRuleIds {
			if id == 0 {
				return status.Error(codes.InvalidArgument, "delete_rule_id must be > 0")
			}
			delete(pendingUpserts, id)
			pendingDeletes[id] = struct{}{}
		}

		if req.Commit {
			committed = true
		}
	}

	if streamIfindex == 0 || !committed {
		return status.Error(codes.InvalidArgument, "stream ended without commit=true; transaction discarded")
	}

	upserts := make([]model.Rule, 0, len(pendingUpserts))
	for _, r := range pendingUpserts {
		upserts = append(upserts, r)
	}
	deletes := make([]uint64, 0, len(pendingDeletes))
	for id := range pendingDeletes {
		deletes = append(deletes, id)
	}

	res, err := s.eng.BatchApplyRules(stream.Context(), streamIfindex, upserts, deletes)
	if err != nil {
		return toGRPCError(err)
	}

	return stream.SendAndClose(&firewallv1.BatchApplyRulesResponse{
		UpsertedCount: res.UpsertedCount,
		DeletedCount:  res.DeletedCount,
		Nic:           nicToProto(res.Nic),
	})
}

func (s *FirewallServer) SyncRules(stream firewallv1.FirewallService_SyncRulesServer) error {
	var streamIfindex uint32
	var committed bool
	desiredByID := make(map[uint64]model.Rule)

	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return toGRPCError(err)
		}
		if committed {
			return status.Error(codes.InvalidArgument, "unexpected frame received after commit=true")
		}

		if req.Ifindex == 0 {
			return status.Error(codes.InvalidArgument, "ifindex must be > 0")
		}
		if streamIfindex == 0 {
			streamIfindex = req.Ifindex
		} else if req.Ifindex != streamIfindex {
			return status.Errorf(codes.InvalidArgument, "inconsistent stream ifindex %d != %d", req.Ifindex, streamIfindex)
		}

		for _, pr := range req.Rules {
			r, err := model.RuleFromProto(pr, streamIfindex)
			if err != nil {
				return status.Error(codes.InvalidArgument, err.Error())
			}
			desiredByID[r.RuleID] = r
		}

		if req.Commit {
			committed = true
		}
	}

	if streamIfindex == 0 || !committed {
		return status.Error(codes.InvalidArgument, "stream ended without commit=true; sync discarded")
	}

	desired := make([]model.Rule, 0, len(desiredByID))
	for _, r := range desiredByID {
		desired = append(desired, r)
	}

	res, err := s.eng.SyncRules(stream.Context(), streamIfindex, desired)
	if err != nil {
		return toGRPCError(err)
	}

	return stream.SendAndClose(&firewallv1.SyncRulesResponse{
		AddedCount:   res.AddedCount,
		UpdatedCount: res.UpdatedCount,
		DeletedCount: res.DeletedCount,
		Nic:          nicToProto(res.Nic),
	})
}

func (s *FirewallServer) ListRules(req *firewallv1.ListRulesRequest, stream firewallv1.FirewallService_ListRulesServer) error {
	if req == nil || req.Ifindex == 0 {
		return status.Error(codes.InvalidArgument, "ifindex must be > 0")
	}

	var listFilter model.ListType
	if req.ListType != firewallv1.ListType_LIST_TYPE_UNSPECIFIED {
		lt, err := model.ListTypeFromProto(req.ListType)
		if err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		listFilter = lt
	}

	var dirFilter model.Direction
	if req.Direction != firewallv1.Direction_DIRECTION_UNSPECIFIED {
		d, err := model.DirectionFromProto(req.Direction)
		if err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		dirFilter = d
	}

	rules, err := s.eng.ListRules(req.Ifindex, listFilter, dirFilter)
	if err != nil {
		return toGRPCError(err)
	}

	for start := 0; start < len(rules); start += streamChunkSize {
		if err := stream.Context().Err(); err != nil {
			return toGRPCError(err)
		}
		end := start + streamChunkSize
		if end > len(rules) {
			end = len(rules)
		}
		chunk := make([]*firewallv1.Rule, 0, end-start)
		for _, r := range rules[start:end] {
			chunk = append(chunk, r.ToProto())
		}
		if err := stream.Send(&firewallv1.ListRulesResponse{Rules: chunk}); err != nil {
			return toGRPCError(err)
		}
	}
	return nil
}

func (s *FirewallServer) SubscribeBlockLogs(req *firewallv1.SubscribeBlockLogsRequest, stream firewallv1.FirewallService_SubscribeBlockLogsServer) error {
	var ifindexFilter uint32
	if req != nil {
		ifindexFilter = req.Ifindex
	}

	ch, err := s.eng.SubscribeBlockLogs(stream.Context(), ifindexFilter)
	if err != nil {
		return toGRPCError(err)
	}

	for {
		select {
		case <-stream.Context().Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			pbEv := &firewallv1.BlockLogEvent{
				TimestampNs: ev.TimestampNs,
				Ifindex:     ev.Ifindex,
				Direction:   ev.Direction.ToProto(),
				Mode:        ev.Mode.ToProto(),
				Reason:      ev.Reason.ToProto(),
				Protocol:    ev.Protocol.ToProto(),
				Family:      ev.Family.ToProto(),
				SrcPort:     uint32(ev.SrcPort),
				DstPort:     uint32(ev.DstPort),
			}
			if ev.Family == model.FamilyIPv6 {
				pbEv.SrcIpV6 = append([]byte(nil), ev.SrcIPv6[:]...)
				pbEv.DstIpV6 = append([]byte(nil), ev.DstIPv6[:]...)
			} else {
				pbEv.SrcIp = ev.SrcIP
				pbEv.DstIp = ev.DstIP
			}
			if err := stream.Send(pbEv); err != nil {
				return toGRPCError(err)
			}
		}
	}
}

func (s *FirewallServer) DebugListKernelRules(
	req *firewallv1.DebugListKernelRulesRequest,
	stream firewallv1.FirewallService_DebugListKernelRulesServer,
) error {
	var ifindexFilter uint32
	if req != nil {
		ifindexFilter = req.Ifindex
	}

	snap, err := s.eng.DebugListKernelRules(ifindexFilter)
	if err != nil {
		return toGRPCError(err)
	}

	states := make([]*firewallv1.KernelNicState, 0, len(snap.NicStates))
	for _, st := range snap.NicStates {
		states = append(states, &firewallv1.KernelNicState{
			Ifindex:        st.Ifindex,
			Mode:           st.Mode.ToProto(),
			MaskBitmap:     st.MaskBitmap,
			Ipv6MaskBitmap: []uint32{st.Mask6Bitmap[0], st.Mask6Bitmap[1], st.Mask6Bitmap[2], st.Mask6Bitmap[3]},
			Flags:          uint32(st.Flags),
		})
	}

	if len(snap.Entries) == 0 {
		if len(states) > 0 {
			return stream.Send(&firewallv1.DebugListKernelRulesResponse{NicStates: states})
		}
		return nil
	}

	for start := 0; start < len(snap.Entries); start += streamChunkSize {
		if err := stream.Context().Err(); err != nil {
			return toGRPCError(err)
		}
		end := start + streamChunkSize
		if end > len(snap.Entries) {
			end = len(snap.Entries)
		}
		entries := make([]*firewallv1.KernelRuleEntry, 0, end-start)
		for _, e := range snap.Entries[start:end] {
			fam := e.Family
			if fam == 0 {
				fam = model.FamilyIPv4
			}
			pe := &firewallv1.KernelRuleEntry{
				Ifindex:     e.Ifindex,
				ListType:    e.ListType.ToProto(),
				Direction:   e.Direction.ToProto(),
				Protocol:    e.Protocol.ToProto(),
				AnyProtocol: e.AnyProtocol,
				AddrId:      e.AddrID,
				Family:      fam.ToProto(),
				IpMasklen:   e.IPMasklen,
				DstPort:     e.DstPort,
				PortMasklen: e.PortMasklen,
				HitCount:    e.HitCount,
			}
			if fam == model.FamilyIPv6 {
				pe.PeerIpV6 = append([]byte(nil), e.PeerIPv6[:]...)
			} else {
				pe.PeerIp = e.PeerIP
			}
			entries = append(entries, pe)
		}

		resp := &firewallv1.DebugListKernelRulesResponse{Entries: entries}
		if start == 0 {
			resp.NicStates = states
		}
		if err := stream.Send(resp); err != nil {
			return toGRPCError(err)
		}
	}
	return nil
}

func (s *FirewallServer) DebugListConntrack(
	req *firewallv1.DebugListConntrackRequest,
	stream firewallv1.FirewallService_DebugListConntrackServer,
) error {
	var ifindexFilter, protoFilter, limit uint32
	var familyFilter model.IpFamily
	if req != nil {
		ifindexFilter = req.Ifindex
		protoFilter = req.Protocol
		limit = req.Limit
		if req.Family != firewallv1.IpFamily_IP_FAMILY_UNSPECIFIED {
			fam, err := model.IpFamilyFromProto(req.Family)
			if err != nil {
				return status.Error(codes.InvalidArgument, err.Error())
			}
			familyFilter = fam
		}
	}
	if protoFilter > 255 {
		return status.Errorf(codes.InvalidArgument, "protocol %d out of [0, 255]", protoFilter)
	}

	entries, err := s.eng.DebugListConntrack(ifindexFilter, uint8(protoFilter), familyFilter, limit)
	if err != nil {
		return toGRPCError(err)
	}

	for start := 0; start < len(entries); start += streamChunkSize {
		if err := stream.Context().Err(); err != nil {
			return toGRPCError(err)
		}
		end := start + streamChunkSize
		if end > len(entries) {
			end = len(entries)
		}
		chunk := make([]*firewallv1.ConntrackEntry, 0, end-start)
		for _, e := range entries[start:end] {
			fam := e.Family
			if fam == 0 {
				fam = model.FamilyIPv4
			}
			pe := &firewallv1.ConntrackEntry{
				Ifindex:    e.Ifindex,
				Family:     fam.ToProto(),
				PortA:      uint32(e.PortA),
				PortB:      uint32(e.PortB),
				Protocol:   e.Protocol.ToProto(),
				LastSeenNs: e.LastSeenNs,
				Flags:      e.Flags,
				IdleMs:     e.IdleMs,
				TtlMs:      e.TTLMs,
			}
			if fam == model.FamilyIPv6 {
				pe.IpAV6 = append([]byte(nil), e.IPAv6[:]...)
				pe.IpBV6 = append([]byte(nil), e.IPBv6[:]...)
			} else {
				pe.IpA = e.IPA
				pe.IpB = e.IPB
			}
			chunk = append(chunk, pe)
		}
		if err := stream.Send(&firewallv1.DebugListConntrackResponse{Entries: chunk}); err != nil {
			return toGRPCError(err)
		}
	}
	return nil
}

func nicToProto(n engine.NicSummary) *firewallv1.NicInfo {
	return &firewallv1.NicInfo{
		Ifindex:        n.Ifindex,
		Mode:           n.Mode.ToProto(),
		BlacklistCount: n.BlacklistCount,
		WhitelistCount: n.WhitelistCount,
		SwapDirection:  n.SwapDirection,
	}
}

func toGRPCError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, engine.ErrWriteLockTimeout):
		return status.Error(codes.DeadlineExceeded, err.Error())
	case errors.Is(err, engine.ErrInvalidArgument):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, engine.ErrNicNotAttached), errors.Is(err, tc.ErrLinkNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, engine.ErrNicAlreadyAttached):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, engine.ErrNotReady):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, engine.ErrResourceExhausted):
		return status.Error(codes.ResourceExhausted, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}
