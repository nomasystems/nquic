%%%-------------------------------------------------------------------
%%% Property-based tests for nquic
%%%-------------------------------------------------------------------
-module(nquic_prop_tests).

-include_lib("triq/include/triq.hrl").
-include_lib("eunit/include/eunit.hrl").
-include_lib("nquic/src/nquic_conn.hrl").
-include_lib("nquic/src/nquic_frame.hrl").
-include_lib("nquic/src/nquic_loss.hrl").
-include_lib("nquic/src/nquic_packet.hrl").
-include_lib("nquic/src/nquic_transport.hrl").
-include_lib("nquic/src/nquic_varint.hrl").

-compile(nowarn_unused_import).

ack_eliciting_counter_bulk_prop_test_() ->
    {timeout, 120, ?_assert(triq:check(triq:numtests(30, prop_ack_eliciting_counter_bulk())))}.

ack_eliciting_counter_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(200, prop_ack_eliciting_counter())))}.

ack_frame() ->
    ?LET(
        {Largest, Delay, FirstRange},
        {packet_number(), varint_1byte(), varint_1byte()},
        #ack{
            largest_acknowledged = Largest,
            delay = Delay,
            first_ack_range = FirstRange,
            ack_ranges = []
        }
    ).

ack_only_not_in_flight_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(500, prop_ack_only_not_in_flight())))}.

ack_ranges_monotonic_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(200, prop_ack_ranges_monotonic())))}.

any_frame() ->
    oneof([
        ping_frame(),
        ack_frame(),
        crypto_frame(),
        stream_frame(),
        max_data_frame(),
        max_stream_data_frame(),
        max_streams_frame(),
        connection_close_frame(),
        handshake_done_frame()
    ]).

apply_cc_event({sent, Size}, {CC, PN}) ->
    {nquic_cc:on_packet_sent(CC, Size, 0), PN};
apply_cc_event({acked, Size, Rtt, Load}, {CC, PN}) ->
    Packet = #sent_packet{
        packet_number = PN,
        time_sent = erlang:monotonic_time(microsecond) + 1,
        size = Size,
        ack_eliciting = true,
        in_flight = true,
        frames = []
    },
    RTTStats = #{smoothed_rtt => Rtt, latest_rtt => Rtt, min_rtt => Rtt, rttvar => Rtt div 2},
    InFlight =
        case Load of
            cwnd_limited -> nquic_cc:get_cwnd(CC);
            app_limited -> 0
        end,
    {nquic_cc:on_packet_acked(CC, Packet, InFlight, RTTStats), PN + 1};
apply_cc_event({lost, fresh}, {CC, PN}) ->
    {nquic_cc:on_congestion_event(CC, 1200, 0, erlang:monotonic_time(microsecond) + 1), PN};
apply_cc_event({lost, stale}, {CC, PN}) ->
    {nquic_cc:on_congestion_event(CC, 1200, 0, 0), PN};
apply_cc_event({mss, Size}, {CC, PN}) ->
    {nquic_cc:set_max_datagram_size(CC, Size), PN};
apply_cc_event({spurious, Bytes}, {CC, PN}) ->
    {nquic_cc:on_spurious_congestion(CC, Bytes), PN};
apply_cc_event(persistent, {CC, PN}) ->
    {nquic_cc:on_persistent_congestion(CC), PN};
apply_cc_event(idle, {CC, PN}) ->
    {nquic_cc:on_idle_reset(CC), PN}.

apply_kind_op({send, Kind, Size}, {State, Kinds, PN, Now}) ->
    State1 = nquic_loss:on_packet_sent(State, application, PN, kind_frames(Kind), Now, Size),
    {{State1, Kinds#{PN => Kind}, PN + 1, Now + 1000}, true};
apply_kind_op({ack, Lo, _}, {_, _, PN, _} = Acc) when Lo >= PN ->
    {Acc, true};
apply_kind_op({ack, Lo, Len}, {State, Kinds, PN, Now}) ->
    Hi = min(Lo + Len, PN - 1),
    {ok, State1, _, _} = nquic_loss:on_ack_received(State, application, [{Lo, Hi}], 0, Now, 0),
    Removed = [
        K
     || #sent_packet{packet_number = P} <- nquic_loss:get_sent_packets(State),
        not lists:keymember(P, #sent_packet.packet_number, nquic_loss:get_sent_packets(State1)),
        K <- [maps:get(P, Kinds)]
    ],
    Ranged = [maps:get(P, Kinds) || P <- lists:seq(Lo, Hi)],
    CwndKept =
        case lists:all(fun(K) -> K =:= ack end, Removed ++ Ranged) of
            true -> nquic_loss:get_cwnd(State1) =:= nquic_loss:get_cwnd(State);
            false -> true
        end,
    {{State1, Kinds, PN, Now + 1000}, CwndKept}.

apply_loss_bound_op({send, Gap}, {State, PN, Now}) ->
    Frames = [#stream{stream_id = PN, offset = 0, length = 0, data = <<>>}],
    State1 = nquic_loss:on_packet_sent(State, application, PN, Frames, Now, 1200),
    {{State1, PN + 1, Now + Gap}, true};
apply_loss_bound_op({ack, Lo, _, _}, {_, PN, _} = Acc) when Lo >= PN ->
    {Acc, true};
apply_loss_bound_op({ack, Lo, Len, Gap}, {State, PN, Now}) ->
    Hi = min(Lo + Len, PN - 1),
    {ok, State1, _, Lost} = nquic_loss:on_ack_received(State, application, [{Lo, Hi}], 0, Now, 0),
    Largest = nquic_loss:get_largest_acked(State1, application),
    {{State1, PN, Now + Gap}, lists:all(fun(#stream{stream_id = Id}) -> Id =< Largest end, Lost)}.

apply_op({send, PN, Size, AE}, State, Now) ->
    Frames =
        case AE of
            true -> [#stream{stream_id = PN, offset = 0, length = 0, data = <<>>}];
            false -> [#padding{}]
        end,
    nquic_loss:on_packet_sent(State, application, PN, Frames, Now, Size);
apply_op({ack, Ranges, _}, State, Now) ->
    {ok, State1, _, _} = nquic_loss:on_ack_received(
        State, application, Ranges, 0, Now, 25_000
    ),
    State1.

apply_ops(Ops, State0) ->
    {Final, _} = lists:foldl(
        fun(Op, {S, T}) ->
            S1 = apply_op(Op, S, T),
            {S1, T + 1000}
        end,
        {State0, 1000},
        Ops
    ),
    Final.

apply_space_clear_op({send, Space, Size, AE}, {State, PN}) ->
    Frames =
        case AE of
            true -> [#ping{}];
            false -> [#padding{}]
        end,
    {nquic_loss:on_packet_sent(State, Space, PN, Frames, PN * 1000, Size), PN + 1};
apply_space_clear_op({clear, initial}, {State, PN}) ->
    {nquic_loss:clear_initial_space(State), PN};
apply_space_clear_op({clear, handshake}, {State, PN}) ->
    {nquic_loss:clear_handshake_spaces(State), PN}.

bytes_in_flight_invariant_bulk_prop_test_() ->
    {timeout, 120, ?_assert(triq:check(triq:numtests(30, prop_bytes_in_flight_invariant_bulk())))}.

bytes_in_flight_invariant_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(200, prop_bytes_in_flight_invariant())))}.

capped_drain_all(State, Wire) ->
    State1 = nquic_protocol_streams_send:drain_pending_sends(State, infinity),
    Flow = State1#conn_state.flow,
    Frames = [F || {_, _, #stream{} = F} <- Flow#conn_flow.pending_app_pre_encoded],
    State2 = State1#conn_state{
        flow = Flow#conn_flow{pending_app_pre_encoded = [], queued_app_send_bytes = 0}
    },
    case Frames of
        [] -> {State2, Wire};
        _ -> capped_drain_all(State2, Frames ++ Wire)
    end.

capped_expected(Size, #conn_state{flow = Flow, streams_state = SS}) ->
    #stream_state{
        send_offset = Off, send_max_data = SMD, pending_send_size = Pending
    } = maps:get(0, SS#conn_streams.streams),
    BufferAvail = max(0, SS#conn_streams.send_buffer_high_water - Pending),
    ConnAvail = max(0, Flow#conn_flow.remote_max_data - Flow#conn_flow.data_sent),
    min(Size, min(BufferAvail, min(ConnAvail, max(0, SMD - Off)))).

capped_grant(Grant, #conn_state{flow = Flow, streams_state = SS} = State) ->
    Streams = SS#conn_streams.streams,
    Stream = maps:get(0, Streams),
    Stream1 = Stream#stream_state{send_max_data = Stream#stream_state.send_max_data + Grant},
    State#conn_state{
        flow = Flow#conn_flow{remote_max_data = Flow#conn_flow.remote_max_data + Grant},
        streams_state = SS#conn_streams{streams = Streams#{0 => Stream1}}
    }.

capped_send_delivery_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(300, prop_capped_send_delivery())))}.

capped_send_empty_fin(State) ->
    {ok, 0, State1} = nquic_protocol:send_stream_capped(0, <<>>, fin, State),
    State1.

capped_send_piece(Piece, Fin, Rest, State, Wire, [Grant | Grants], Ok) ->
    Expected = capped_expected(byte_size(Piece), State),
    {ok, Queued, State1} = nquic_protocol:send_stream_capped(0, Piece, Fin, State),
    Blocked = maps:is_key(0, (State1#conn_state.streams_state)#conn_streams.blocked_streams),
    case Queued =:= byte_size(Piece) of
        true ->
            Ok1 = Ok andalso Queued =:= Expected andalso not Blocked,
            capped_send_pieces_loop(Rest, State1, Wire, Grants ++ [Grant], Ok1);
        false ->
            Ok1 = Ok andalso Queued =:= Expected andalso Blocked,
            <<_:Queued/binary, Tail/binary>> = Piece,
            {State2, Wire1} = capped_drain_all(capped_grant(Grant, State1), Wire),
            capped_send_piece(Tail, Fin, Rest, State2, Wire1, Grants ++ [Grant], Ok1)
    end.

capped_send_pieces(Sizes) ->
    {Pieces, _} = lists:mapfoldl(
        fun(Size, Off) ->
            {<<<<((Off + K) rem 251)>> || K <- lists:seq(0, Size - 1)>>, Off + Size}
        end,
        0,
        Sizes
    ),
    Pieces.

capped_send_pieces_loop([], State, Wire, _Grants, Ok) ->
    {capped_send_empty_fin(State), Wire, Ok};
capped_send_pieces_loop([Piece], State, Wire, Grants, Ok) ->
    capped_send_piece(Piece, fin, [], State, Wire, Grants, Ok);
capped_send_pieces_loop([Piece | Rest], State, Wire, Grants, Ok) ->
    capped_send_piece(Piece, nofin, Rest, State, Wire, Grants, Ok).

capped_send_state(ConnWindow, StreamWindow, HighWater) ->
    Stream = #stream_state{
        stream_id = 0,
        type = bidi,
        send_state = ready,
        send_max_data = StreamWindow,
        recv_window = 1 bsl 20
    },
    #conn_state{
        role = client,
        dcid = <<1, 2, 3, 4>>,
        flow = #conn_flow{remote_max_data = ConnWindow},
        streams_state = #conn_streams{
            streams = #{0 => Stream}, send_buffer_high_water = HighWater
        },
        loss_state = nquic_loss:init()
    }.

capped_wire_ok(Input, Wire) ->
    Sorted = lists:keysort(#stream.offset, Wire),
    {Contiguous, _} = lists:foldl(
        fun(#stream{offset = Off, length = Len}, {Acc, Next}) ->
            {Acc andalso Off =:= Next, Next + Len}
        end,
        {true, 0},
        Sorted
    ),
    Data = iolist_to_binary([D || #stream{data = D} <- Sorted]),
    Fins = [Off || #stream{fin = true, offset = Off} <- Sorted],
    LastOff =
        case Sorted of
            [] -> none;
            _ -> (lists:last(Sorted))#stream.offset
        end,
    Contiguous andalso Data =:= Input andalso Fins =:= [LastOff].

cc_event() ->
    oneof([
        {sent, int(1, 65527)},
        {acked, int(1, 65527), int(1, 500_000), oneof([cwnd_limited, app_limited])},
        {lost, oneof([fresh, stale])},
        {mss, int(1200, 65527)},
        {spurious, int(1, 65527)},
        persistent,
        idle
    ]).

cc_idle_reset_halves_cwnd_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(1000, prop_cc_idle_reset_halves_cwnd())))}.

collapse_ranges([]) ->
    [];
collapse_ranges([P | Rest]) ->
    collapse_ranges(Rest, P, P, []).

collapse_ranges([], Hi, Lo, Acc) ->
    lists:reverse([{Lo, Hi} | Acc]);
collapse_ranges([P | Rest], Hi, Lo, Acc) when P =:= Lo - 1 ->
    collapse_ranges(Rest, Hi, P, Acc);
collapse_ranges([P | Rest], Hi, Lo, Acc) ->
    collapse_ranges(Rest, P, P, [{Lo, Hi} | Acc]).

connection_close_frame() ->
    ?LET(
        {Code, FrameType, Reason},
        {varint(), varint(), small_binary()},
        #connection_close{error_code = Code, frame_type = FrameType, reason_phrase = Reason}
    ).

connection_id_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(1000, prop_connection_id_valid())))}.

credit_allowed(SId, State) ->
    #conn_flow{local_max_data = Max, data_received = Received} = State#conn_state.flow,
    StreamRoom =
        case maps:find(SId, credit_streams(State)) of
            {ok, #stream_state{recv_window = 0}} -> 0;
            {ok, #stream_state{recv_window = W, recv_max_offset = Off}} -> W - Off;
            error -> nquic_flow:stream_recv_window(SId, State)
        end,
    max(0, min(StreamRoom, Max - Received)).

credit_apply({arrive, Idx, Want}, State, Model) ->
    SId = Idx * 4,
    case credit_stream_model(Idx, Model) of
        #{phase := closed} ->
            {State, Model};
        #{offset := Off, consumed := SC, phase := Phase} = SM ->
            Len = min(Want, credit_allowed(SId, State)),
            Frame = #stream{
                stream_id = SId,
                offset = Off,
                length = Len,
                fin = false,
                data = binary:copy(<<"a">>, Len)
            },
            {ok, _, State1} = nquic_protocol_recv:handle_frame(Frame, credit_header(), State),
            Dropped =
                case Phase of
                    stopped -> Len;
                    open -> 0
                end,
            SM1 = SM#{offset := Off + Len, consumed := SC + Dropped},
            {State1, credit_put(Idx, SM1, Dropped, Model)}
    end;
credit_apply({read, Idx}, State, Model) ->
    case nquic_protocol:read_stream(Idx * 4, State) of
        {ok, Data, _, State1} ->
            #{consumed := SC} = SM = credit_stream_model(Idx, Model),
            Len = byte_size(Data),
            {State1, credit_put(Idx, SM#{consumed := SC + Len}, Len, Model)};
        {error, _} ->
            {State, Model}
    end;
credit_apply({reset, Idx}, State, Model) ->
    case credit_stream_model(Idx, Model) of
        #{phase := closed} ->
            {State, Model};
        #{offset := Off, consumed := SC} = SM ->
            Frame = #reset_stream{stream_id = Idx * 4, app_error_code = 0, final_size = Off},
            {ok, _, State1} = nquic_protocol_recv:handle_frame(Frame, credit_header(), State),
            SM1 = SM#{consumed := Off, phase := closed},
            {State1, credit_put(Idx, SM1, Off - SC, Model)}
    end;
credit_apply({stop, Idx}, State, Model) ->
    case {credit_stream_model(Idx, Model), maps:is_key(Idx * 4, credit_streams(State))} of
        {#{phase := open, offset := Off, consumed := SC} = SM, true} ->
            {ok, State1} = nquic_protocol:stop_sending(Idx * 4, 0, State),
            SM1 = SM#{consumed := Off, phase := stopped},
            {State1, credit_put(Idx, SM1, Off - SC, Model)};
        _ ->
            {State, Model}
    end.

credit_header() ->
    #short_header{dcid = <<>>, packet_number = 0}.

credit_ok(State0, State, Model, ConnWindow, StreamWindow) ->
    #{consumed := Consumed} = Model,
    Max0 = (State0#conn_state.flow)#conn_flow.local_max_data,
    #conn_flow{local_max_data = Max, data_received = Received} = State#conn_state.flow,
    Grant = min(Consumed + ConnWindow, ?VARINT_MAX),
    ConnOk =
        Max =< max(ConnWindow, Grant) andalso
            (Max =:= Max0 orelse Max =:= Grant) andalso
            Received - Consumed =< ConnWindow andalso
            2 * (Max - Consumed) >= ConnWindow andalso
            (Received =/= Consumed orelse Max > Received),
    ConnOk andalso
        lists:all(
            fun({SId, Stream}) ->
                credit_stream_ok(Stream, credit_stream_model(SId div 4, Model), StreamWindow)
            end,
            maps:to_list(credit_streams(State))
        ).

credit_op() ->
    oneof([
        {arrive, int(0, 2), int(0, 9000)},
        {arrive, int(0, 2), int(0, 9000)},
        {read, int(0, 2)},
        {reset, int(0, 2)},
        {stop, int(0, 2)}
    ]).

credit_put(Idx, SM, Added, #{consumed := C, streams := Streams} = Model) ->
    Model#{consumed := C + Added, streams := Streams#{Idx => SM}}.

credit_run([], _State, _Model, _ConnWindow, _StreamWindow) ->
    true;
credit_run([Op | Rest], State, Model, ConnWindow, StreamWindow) ->
    {State1, Model1} = credit_apply(Op, State, Model),
    case credit_ok(State, State1, Model1, ConnWindow, StreamWindow) of
        true -> credit_run(Rest, State1, Model1, ConnWindow, StreamWindow);
        false -> false
    end.

credit_state(ConnWindow, StreamWindow) ->
    Local = #transport_params{
        initial_max_data = ConnWindow,
        initial_max_stream_data_bidi_local = StreamWindow,
        initial_max_stream_data_bidi_remote = StreamWindow,
        initial_max_stream_data_uni = StreamWindow,
        initial_max_streams_bidi = 100,
        initial_max_streams_uni = 100
    },
    nquic_flow:init_conn_limits(#conn_state{
        role = server,
        dcid = <<1, 2, 3, 4>>,
        local_params = Local,
        remote_params = #transport_params{},
        loss_state = nquic_loss:init(),
        streams_state = #conn_streams{next_bidi_stream = 1, next_uni_stream = 3}
    }).

credit_stream_model(Idx, #{streams := Streams}) ->
    maps:get(Idx, Streams, #{offset => 0, consumed => 0, phase => open}).

credit_stream_ok(Stream, #{consumed := SC, offset := Off, phase := Phase}, StreamWindow) ->
    #stream_state{
        recv_window = Window,
        app_buffer_size = Buffered,
        recv_state = RecvState
    } = Stream,
    Bounded = Window =< max(StreamWindow, SC + StreamWindow) andalso Buffered =< StreamWindow,
    Live =
        case {Phase, RecvState} of
            {open, recv} ->
                2 * (Window - SC) >= StreamWindow andalso (Off =/= SC orelse Window > Off);
            _ ->
                true
        end,
    Bounded andalso Live.

credit_streams(#conn_state{streams_state = #conn_streams{streams = Streams}}) ->
    Streams.

credit_window(Max) ->
    oneof([int(1, 4), int(1, Max)]).

held_apply({hold, Idx}, State, Model) ->
    case nquic_protocol:read_stream(Idx * 4, on_consume, State) of
        {ok, Data, _, State1} ->
            Len = byte_size(Data),
            Model1 = held_put(Idx, held_of(Idx, Model) + Len, Model),
            {ok, State1, credit_put(Idx, credit_stream_model(Idx, Model1), Len, Model1)};
        {error, _} ->
            {ok, State, Model}
    end;
held_apply({consume, Idx, Want}, State, Model) ->
    Held = held_of(Idx, Model),
    N =
        case Want of
            all -> Held;
            _ -> Want
        end,
    Present = maps:is_key(Idx * 4, credit_streams(State)),
    case {Present, N =< Held, nquic_protocol:consume_stream(Idx * 4, N, State)} of
        {false, _, {error, stream_not_found}} ->
            {ok, State, Model};
        {true, false, {error, {exceeds_held, Held}}} ->
            {ok, State, Model};
        {true, true, {ok, State1}} ->
            Model1 = held_put(Idx, Held - N, Model),
            {ok, State1, credit_put(Idx, held_release(credit_stream_model(Idx, Model), N), 0, Model1)};
        _ ->
            false
    end;
held_apply({Kind, Idx} = Op, State, Model) when Kind =:= reset; Kind =:= stop ->
    #{phase := Before} = credit_stream_model(Idx, Model),
    {State1, #{consumed := C} = Model1} = credit_apply(Op, State, Model),
    #{phase := After} = credit_stream_model(Idx, Model1),
    case Before =:= open andalso After =/= open of
        true -> {ok, State1, Model1#{consumed := C - held_of(Idx, Model)}};
        false -> {ok, State1, Model1}
    end;
held_apply(Op, State, Model) ->
    {State1, Model1} = credit_apply(Op, State, Model),
    {ok, State1, Model1}.

held_of(Idx, #{held := Held}) ->
    maps:get(Idx, Held, 0).

held_op() ->
    oneof([
        credit_op(),
        {hold, int(0, 2)},
        {hold, int(0, 2)},
        {consume, int(0, 2), oneof([all, int(0, 9000)])}
    ]).

held_put(Idx, N, #{held := Held} = Model) ->
    Model#{held := Held#{Idx => N}}.

held_release(#{phase := open, consumed := SC} = SM, N) ->
    SM#{consumed := SC + N};
held_release(SM, _N) ->
    SM.

held_run([], _State, _Model, _ConnWindow, _StreamWindow) ->
    true;
held_run([Op | Rest], State, Model, ConnWindow, StreamWindow) ->
    case held_apply(Op, State, Model) of
        {ok, State1, Model1} ->
            credit_ok(State, State1, Model1, ConnWindow, StreamWindow) andalso
                held_run(Rest, State1, Model1, ConnWindow, StreamWindow);
        false ->
            false
    end.

crypto_fragments() ->
    ?LET(
        Flight,
        ?SUCHTHAT(B, binary(), byte_size(B) > 0),
        ?LET(
            Ranges,
            non_empty(list({int(0, byte_size(Flight) - 1), int(1, byte_size(Flight))})),
            {Flight, [
                {Off, min(Len, byte_size(Flight) - Off)}
             || {Off, Len} <- Ranges
            ]}
        )
    ).

crypto_frame() ->
    ?LET(
        {Offset, Data},
        {varint(), small_binary()},
        #crypto{offset = Offset, data = Data}
    ).

cubic_ack_after_any_events_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(1000, prop_cubic_ack_after_any_events())))}.

cubic_after(SlowStart, Events) ->
    lists:foldl(fun apply_cc_event/2, {nquic_cc:new(cubic, #{slow_start => SlowStart}), 0}, Events).

cubic_app_limited_ack_keeps_cwnd_prop_test_() ->
    {timeout, 60,
        ?_assert(triq:check(triq:numtests(1000, prop_cubic_app_limited_ack_keeps_cwnd())))}.

cubic_curve_starts_at_cwnd_epoch_prop_test_() ->
    {timeout, 60,
        ?_assert(triq:check(triq:numtests(1000, prop_cubic_curve_starts_at_cwnd_epoch())))}.

cubic_epoch_growth_clamped_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(1000, prop_cubic_epoch_growth_clamped())))}.

cubic_rollback_after_every_lost_byte_prop_test_() ->
    {timeout, 60,
        ?_assert(triq:check(triq:numtests(1000, prop_cubic_rollback_after_every_lost_byte())))}.

frame_roundtrip_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(500, prop_frame_roundtrip())))}.

frames_equal(#ping{}, #ping{}) ->
    true;
frames_equal(#handshake_done{}, #handshake_done{}) ->
    true;
frames_equal(
    #ack{largest_acknowledged = L1, delay = D1, first_ack_range = F1, ack_ranges = R1},
    #ack{largest_acknowledged = L2, delay = D2, first_ack_range = F2, ack_ranges = R2}
) ->
    L1 =:= L2 andalso D1 =:= D2 andalso F1 =:= F2 andalso R1 =:= R2;
frames_equal(#crypto{offset = O1, data = D1}, #crypto{offset = O2, data = D2}) ->
    O1 =:= O2 andalso D1 =:= D2;
frames_equal(
    #stream{stream_id = S1, offset = O1, fin = F1, data = D1},
    #stream{stream_id = S2, offset = O2, fin = F2, data = D2}
) ->
    S1 =:= S2 andalso O1 =:= O2 andalso F1 =:= F2 andalso D1 =:= D2;
frames_equal(#max_data{max_data = M1}, #max_data{max_data = M2}) ->
    M1 =:= M2;
frames_equal(
    #max_stream_data{stream_id = S1, max_stream_data = M1},
    #max_stream_data{stream_id = S2, max_stream_data = M2}
) ->
    S1 =:= S2 andalso M1 =:= M2;
frames_equal(
    #max_streams{is_uni = U1, max_streams = M1},
    #max_streams{is_uni = U2, max_streams = M2}
) ->
    U1 =:= U2 andalso M1 =:= M2;
frames_equal(
    #connection_close{error_code = E1, frame_type = F1, reason_phrase = R1},
    #connection_close{error_code = E2, frame_type = F2, reason_phrase = R2}
) ->
    E1 =:= E2 andalso F1 =:= F2 andalso R1 =:= R2;
frames_equal(_, _) ->
    false.

gen_loss_ops(N) ->
    gen_loss_ops(N, 0, [], []).

gen_loss_ops(0, _NextPN, _InFlight, Acc) ->
    lists:reverse(Acc);
gen_loss_ops(N, NextPN, InFlight, Acc) ->
    ?LET(
        OpKind,
        weighted_op_kind(InFlight),
        case OpKind of
            send ->
                ?LET(
                    {Sz, AE},
                    {int(100, 1500), bool()},
                    gen_loss_ops(
                        N - 1,
                        NextPN + 1,
                        [{NextPN, Sz, AE} | InFlight],
                        [{send, NextPN, Sz, AE} | Acc]
                    )
                );
            ack when InFlight =/= [] ->
                ?LET(
                    Ranges,
                    pick_ranges([PN || {PN, _, _} <- InFlight]),
                    begin
                        Acked = [
                            PN
                         || PN <- [P || {P, _, _} <- InFlight],
                            in_any_range(PN, Ranges)
                        ],
                        gen_loss_ops(
                            N - 1,
                            NextPN,
                            [E || {PN, _, _} = E <- InFlight, not lists:member(PN, Acked)],
                            [{ack, Ranges, NextPN * 100 + 1} | Acc]
                        )
                    end
                );
            ack ->
                gen_loss_ops(N, NextPN, InFlight, Acc)
        end
    ).

handshake_done_frame() -> #handshake_done{}.

handshake_probe_crypto_cover_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(500, prop_handshake_probe_crypto_cover())))}.

in_any_range(_PN, []) -> false;
in_any_range(PN, [{Lo, Hi} | _]) when PN >= Lo, PN =< Hi -> true;
in_any_range(PN, [_ | Rest]) -> in_any_range(PN, Rest).

in_flight_matches_tracked(State) ->
    InFlight = [P || P <- nquic_loss:get_sent_packets(State), P#sent_packet.in_flight],
    nquic_loss:get_bytes_in_flight(State) =:= lists:sum([P#sent_packet.size || P <- InFlight]) andalso
        nquic_loss:get_ack_eliciting_in_flight(State) =:=
            length([P || P <- InFlight, P#sent_packet.ack_eliciting]).

kind_frames(stream) ->
    [#stream{stream_id = 0, offset = 0, length = 0, data = <<>>}];
kind_frames(ack) ->
    [#ack{largest_acknowledged = 0, delay = 0, first_ack_range = 0}];
kind_frames(padding) ->
    [#padding{}];
kind_frames(ack_padding) ->
    [#ack{largest_acknowledged = 0, delay = 0, first_ack_range = 0}, #padding{}].

loss_bound_op() ->
    oneof([
        {send, int(0, 400_000)},
        {ack, int(0, 40), int(0, 5), int(0, 400_000)}
    ]).

loss_op_seq() ->
    ?LET(N, int(1, 30), gen_loss_ops(N)).

loss_op_seq_bulk() ->
    ?LET(N, int(150, 800), gen_loss_ops(N)).

max_data_frame() ->
    ?LET(
        Max,
        varint(),
        #max_data{max_data = Max}
    ).

max_stream_data_frame() ->
    ?LET(
        {StreamId, Max},
        {stream_id(), varint()},
        #max_stream_data{stream_id = StreamId, max_stream_data = Max}
    ).

max_streams_frame() ->
    ?LET(
        {IsUni, Max},
        {bool(), int(0, (1 bsl 60) - 1)},
        #max_streams{is_uni = IsUni, max_streams = Max}
    ).

no_loss_above_largest_acked_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(1000, prop_no_loss_above_largest_acked())))}.

non_decreasing([]) -> true;
non_decreasing([_]) -> true;
non_decreasing([A, B | Rest]) when A =< B -> non_decreasing([B | Rest]);
non_decreasing(_) -> false.

non_empty_subset([X]) ->
    [X];
non_empty_subset(PNs) ->
    ?LET(Mask, vector(length(PNs), bool()), begin
        Picked = [PN || {PN, true} <- lists:zip(PNs, Mask)],
        case Picked of
            [] -> [hd(PNs)];
            _ -> Picked
        end
    end).

nquic_loss_init_state() ->
    ?LET(
        Sample,
        int(1_000, 200_000),
        begin
            S0 = nquic_loss:init(),
            S1 = nquic_loss:on_packet_sent(S0, application, 0, [#ping{}], 0, 100),
            {ok, S2, _, _} = nquic_loss:on_ack_received(
                S1, application, [{0, 0}], 0, Sample, 25_000
            ),
            S2
        end
    ).

packet_kind_op() ->
    oneof([
        {send, oneof([stream, ack, padding, ack_padding]), int(50, 1500)},
        {ack, int(0, 40), int(0, 5)}
    ]).

packet_number() -> int(0, 16#FFFFFFFF).

packet_number_roundtrip_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(1000, prop_packet_number_roundtrip())))}.

pick_ranges(PNs) when PNs =/= [] ->
    ?LET(
        Subset,
        non_empty_subset(PNs),
        collapse_ranges(lists:reverse(lists:usort(Subset)))
    ).

ping_frame() -> #ping{}.

prop_ack_eliciting_counter() ->
    ?FORALL(
        Ops,
        loss_op_seq(),
        begin
            Final = apply_ops(Ops, nquic_loss:init()),
            Sent = nquic_loss:get_sent_packets(Final),
            Recount = length(
                [P || P <- Sent, P#sent_packet.ack_eliciting, P#sent_packet.in_flight]
            ),
            nquic_loss:get_ack_eliciting_in_flight(Final) =:= Recount
        end
    ).

prop_ack_eliciting_counter_bulk() ->
    ?FORALL(
        Ops,
        loss_op_seq_bulk(),
        begin
            Final = apply_ops(Ops, nquic_loss:init()),
            Sent = nquic_loss:get_sent_packets(Final),
            Recount = length(
                [P || P <- Sent, P#sent_packet.ack_eliciting, P#sent_packet.in_flight]
            ),
            nquic_loss:get_ack_eliciting_in_flight(Final) =:= Recount
        end
    ).

prop_ack_only_not_in_flight() ->
    ?FORALL(
        Ops,
        list(packet_kind_op()),
        begin
            {_, Checks} = lists:foldl(
                fun(Op, {Acc, Results}) ->
                    {{State1, _, _, _} = Next, CwndKept} = apply_kind_op(Op, Acc),
                    InFlightOk =
                        nquic_loss:get_bytes_in_flight(State1) =:= rfc_bytes_in_flight(State1),
                    {Next, [InFlightOk andalso CwndKept | Results]}
                end,
                {{nquic_loss:init(), #{}, 0, 1000}, []},
                Ops
            ),
            lists:all(fun(Ok) -> Ok end, Checks)
        end
    ).

prop_ack_ranges_monotonic() ->
    ?FORALL(
        Ops,
        loss_op_seq(),
        begin
            {Largests, _} = lists:foldl(
                fun(Op, {Acc, S}) ->
                    S1 = apply_op(Op, S, 1000 + length(Acc) * 1000),
                    L = nquic_loss:get_largest_acked(S1, application),
                    {[L | Acc], S1}
                end,
                {[], nquic_loss:init()},
                Ops
            ),
            non_decreasing(lists:reverse(Largests))
        end
    ).

prop_bytes_in_flight_invariant() ->
    ?FORALL(
        Ops,
        loss_op_seq(),
        begin
            Final = apply_ops(Ops, nquic_loss:init()),
            Sent = nquic_loss:get_sent_packets(Final),
            ExpectedInFlight = lists:sum(
                [P#sent_packet.size || P <- Sent, P#sent_packet.in_flight]
            ),
            nquic_loss:get_bytes_in_flight(Final) =:= ExpectedInFlight
        end
    ).

prop_bytes_in_flight_invariant_bulk() ->
    ?FORALL(
        Ops,
        loss_op_seq_bulk(),
        begin
            Final = apply_ops(Ops, nquic_loss:init()),
            Sent = nquic_loss:get_sent_packets(Final),
            ExpectedInFlight = lists:sum(
                [P#sent_packet.size || P <- Sent, P#sent_packet.in_flight]
            ),
            nquic_loss:get_bytes_in_flight(Final) =:= ExpectedInFlight
        end
    ).

prop_capped_send_delivery() ->
    ?FORALL(
        {Sizes, ConnWindow, StreamWindow, HighWater, Grants},
        {
            list(int(0, 5000)),
            int(0, 6000),
            int(0, 6000),
            int(1, 6000),
            non_empty(list(int(1, 4000)))
        },
        begin
            State0 = capped_send_state(ConnWindow, StreamWindow, HighWater),
            Pieces = capped_send_pieces(Sizes),
            Input = iolist_to_binary(Pieces),
            {State1, Wire1, Ok} = capped_send_pieces_loop(Pieces, State0, [], Grants, true),
            {_, Wire2} = capped_drain_all(State1, Wire1),
            Ok andalso capped_wire_ok(Input, Wire2)
        end
    ).

prop_cc_idle_reset_halves_cwnd() ->
    ?FORALL(
        {Algo, SlowStart, Events},
        {oneof([cubic, newreno]), oneof([standard, hystart_plus_plus]), list(cc_event())},
        begin
            Init = {nquic_cc:new(Algo, #{slow_start => SlowStart}), 0},
            {CC0, _} = lists:foldl(fun apply_cc_event/2, Init, Events),
            CC1 = nquic_cc:on_idle_reset(CC0),
            Cwnd = nquic_cc:get_cwnd(CC0),
            IW = nquic_cc_newreno:initial_window(nquic_cc:get_max_datagram_size(CC0)),
            nquic_cc:get_cwnd(CC1) =:= max(Cwnd div 2, min(IW, Cwnd)) andalso
                nquic_cc:get_ssthresh(CC1) =:= max(nquic_cc:get_ssthresh(CC0), (Cwnd * 3) div 4)
        end
    ).

prop_connection_id_valid() ->
    ?FORALL(
        Len,
        int(1, 20),
        begin
            CID = nquic_keys:generate_connection_id(Len),
            byte_size(CID) =:= Len
        end
    ).

prop_cubic_ack_after_any_events() ->
    ?FORALL(
        {SlowStart, Events},
        {oneof([standard, hystart_plus_plus]), list(cc_event())},
        begin
            Init = {nquic_cc:new(cubic, #{slow_start => SlowStart}), 0},
            Final = lists:foldl(
                fun apply_cc_event/2, Init, Events ++ [{acked, 1200, 25_000, cwnd_limited}]
            ),
            {CC, _} = Final,
            is_integer(nquic_cc:get_cwnd(CC))
        end
    ).

prop_cubic_app_limited_ack_keeps_cwnd() ->
    ?FORALL(
        {SlowStart, Events, Size, Rtt},
        {oneof([standard, hystart_plus_plus]), list(cc_event()), int(1, 65527), int(1, 500_000)},
        begin
            {CC0, _} = Acc = cubic_after(SlowStart, Events),
            Slack = 3 * nquic_cc:get_max_datagram_size(CC0),
            ?IMPLIES(
                nquic_cc:get_cwnd(CC0) > Slack,
                begin
                    {CC1, _} = apply_cc_event({acked, Size, Rtt, app_limited}, Acc),
                    nquic_cc:get_cwnd(CC1) =:= nquic_cc:get_cwnd(CC0)
                end
            )
        end
    ).

prop_cubic_curve_starts_at_cwnd_epoch() ->
    ?FORALL(
        {WMax, CwndEpoch, MSS},
        {int(0, 100_000_000), int(2400, 100_000_000), int(1200, 65527)},
        begin
            {K, Origin} = nquic_cc_cubic:cubic_epoch(WMax, CwndEpoch, MSS),
            Start = Origin - 0.4 * K * K * K * MSS,
            K >= 0 andalso Origin =:= max(WMax, CwndEpoch) andalso abs(Start - CwndEpoch) =< 1
        end
    ).

prop_cubic_epoch_growth_clamped() ->
    ?FORALL(
        {SlowStart, Events, Rtt},
        {oneof([standard, hystart_plus_plus]), list(cc_event()), int(1, 100_000_000)},
        begin
            {CC0, _} = Acc = cubic_after(SlowStart, Events ++ [{lost, fresh}]),
            MSS = nquic_cc:get_max_datagram_size(CC0),
            {CC1, _} = apply_cc_event({acked, MSS, Rtt, cwnd_limited}, Acc),
            nquic_cc:get_cwnd(CC1) - nquic_cc:get_cwnd(CC0) =< MSS div 2
        end
    ).

prop_cubic_rollback_after_every_lost_byte() ->
    ?FORALL(
        {SlowStart, Events, [Last | Rest] = Lost},
        {oneof([standard, hystart_plus_plus]), list(cc_event()), non_empty(list(int(1, 1500)))},
        begin
            {CC0, _} = cubic_after(SlowStart, Events),
            SentTime = erlang:monotonic_time(microsecond) + 1,
            CC1 = nquic_cc:on_congestion_event(CC0, lists:sum(Lost), 0, SentTime),
            CC2 = lists:foldl(fun(B, C) -> nquic_cc:on_spurious_congestion(C, B) end, CC1, Rest),
            CC3 = nquic_cc:on_spurious_congestion(CC2, Last),
            nquic_cc:get_cwnd(CC2) =:= nquic_cc:get_cwnd(CC1) andalso
                nquic_cc:get_cwnd(CC3) =:= nquic_cc:get_cwnd(CC0)
        end
    ).

prop_frame_roundtrip() ->
    ?FORALL(
        Frame,
        any_frame(),
        begin
            Encoded = iolist_to_binary(nquic_frame:encode(Frame)),
            {ok, Decoded, <<>>} = nquic_frame:decode(Encoded),
            frames_equal(Frame, Decoded)
        end
    ).

prop_handshake_probe_crypto_cover() ->
    ?FORALL(
        {Flight, Fragments},
        crypto_fragments(),
        begin
            LS = lists:foldl(
                fun({PN, {Off, Len}}, Acc) ->
                    Frame = #crypto{offset = Off, data = binary:part(Flight, Off, Len)},
                    nquic_loss:on_packet_sent(Acc, handshake, PN, [Frame], 0, 100)
                end,
                nquic_loss:init(),
                lists:zip(lists:seq(0, length(Fragments) - 1), Fragments)
            ),
            State0 = #conn_state{
                role = server,
                crypto = #conn_crypto{keys = #{}},
                loss_state = LS,
                flow = #conn_flow{}
            },
            State1 = nquic_protocol_send:queue_handshake_probes(handshake, State0),
            Probes = lists:reverse((State1#conn_state.flow)#conn_flow.pending_handshake_frames),
            Covered = lists:usort(
                lists:append([lists:seq(Off, Off + Len - 1) || {Off, Len} <- Fragments])
            ),
            ProbeBytes = lists:append(
                [lists:seq(O, O + byte_size(D) - 1) || #crypto{offset = O, data = D} <- Probes]
            ),
            Ends = [{O, O + byte_size(D)} || #crypto{offset = O, data = D} <- Probes],
            ProbeBytes =:= Covered andalso
                lists:all(
                    fun(#crypto{offset = O, data = D}) ->
                        D =:= binary:part(Flight, O, byte_size(D))
                    end,
                    Probes
                ) andalso
                lists:all(
                    fun({{_, End}, {Next, _}}) -> End < Next end,
                    lists:zip(lists:droplast(Ends), tl(Ends))
                )
        end
    ).

prop_no_loss_above_largest_acked() ->
    ?FORALL(
        Ops,
        list(loss_bound_op()),
        begin
            {_, Checks} = lists:foldl(
                fun(Op, {Acc, Results}) ->
                    {Next, Ok} = apply_loss_bound_op(Op, Acc),
                    {Next, [Ok | Results]}
                end,
                {{nquic_loss:init(), 0, 0}, []},
                Ops
            ),
            lists:all(fun(Ok) -> Ok end, Checks)
        end
    ).

prop_packet_number_roundtrip() ->
    ?FORALL(
        {LargestAcked, Delta},
        {int(0, 16#FFFFFFFF), int(0, 16#FFFF)},
        begin
            PN = LargestAcked + Delta,
            {PnLen, TruncatedPN} = nquic_packet_number:encode(PN, LargestAcked),
            Decoded = nquic_packet_number:decode(LargestAcked, TruncatedPN, PnLen),
            PN =:= Decoded
        end
    ).

prop_pto_monotonic() ->
    ?FORALL(
        {Initial, K},
        {nquic_loss_init_state(), int(0, 6)},
        begin
            States = lists:foldl(
                fun(_, [S | _] = Acc) -> [nquic_loss:on_pto(S) | Acc] end,
                [Initial],
                lists:seq(1, K)
            ),
            PTOs = [nquic_loss:get_pto_timeout(S, 25_000) || S <- lists:reverse(States)],
            non_decreasing(PTOs)
        end
    ).

prop_recv_credit_bounded() ->
    ?FORALL(
        {ConnWindow, StreamWindow, Ops},
        {credit_window(20000), credit_window(8000), list(credit_op())},
        begin
            Model = #{consumed => 0, streams => #{}},
            credit_run(Ops, credit_state(ConnWindow, StreamWindow), Model, ConnWindow, StreamWindow)
        end
    ).

-doc """
Arrivals, reads that give credit back at once, reads that hold the stream
credit, consumes, resets and stops on three streams. The stream model counts
the released octets, so the receive credit checks bound the stream limit by the
released octets plus one window, and the connection limit by the octets read
in both modes plus one window.
""".
prop_stream_credit_held_bounded() ->
    ?FORALL(
        {ConnWindow, StreamWindow, Ops},
        {credit_window(20000), credit_window(8000), list(held_op())},
        begin
            Model = #{consumed => 0, streams => #{}, held => #{}},
            held_run(Ops, credit_state(ConnWindow, StreamWindow), Model, ConnWindow, StreamWindow)
        end
    ).

-doc """
Equal backlogs drained with random limits: after every call, no stream
has used more than two shares of budget (frame octets) beyond another.
""".
prop_send_round_robin_spread() ->
    ?FORALL(
        {N, Limits},
        {int(2, 24), non_empty(list(int(1, 12000)))},
        begin
            State0 = nquic_send_round_robin_tests:buffered_streams(N, 1 bsl 20),
            PB = nquic_protocol_send:packet_payload_budget(State0),
            Bound = 2 * max(PB, lists:max(Limits) div N),
            Drained = maps:from_list([{4 * I, 0} || I <- lists:seq(0, N - 1)]),
            rr_spread_holds(Limits, Bound, Drained, State0)
        end
    ).

prop_space_clear_in_flight() ->
    ?FORALL(
        Ops,
        list(space_clear_in_flight_op()),
        begin
            {_, Checks} = lists:foldl(
                fun(Op, {Acc, Results}) ->
                    {State1, _} = Next = apply_space_clear_op(Op, Acc),
                    {Next, [in_flight_matches_tracked(State1) | Results]}
                end,
                {{nquic_loss:init(), 0}, []},
                Ops
            ),
            lists:all(fun(Ok) -> Ok end, Checks)
        end
    ).

prop_stream_recv_buffer_permutation() ->
    ?FORALL(
        {N, ChunkSize},
        {int(1, 200), int(1, 16)},
        ?FORALL(
            Perm,
            shuffled_chunks(N, ChunkSize),
            begin
                Final = lists:foldl(
                    fun({Offset, Data}, S) ->
                        Frame = #stream{stream_id = 0, offset = Offset, data = Data, fin = false},
                        {ok, S1} = nquic_stream_statem:handle_recv(S, Frame),
                        S1
                    end,
                    nquic_stream_statem:new(0, bidi),
                    Perm
                ),
                Total = N * ChunkSize,
                Expected = list_to_binary([B band 255 || B <- lists:seq(0, Total - 1)]),
                Final#stream_state.recv_offset =:= Total andalso
                    iolist_to_binary(Final#stream_state.app_buffer) =:= Expected
            end
        )
    ).

prop_transport_params_roundtrip() ->
    ?FORALL(
        Params,
        transport_params(),
        begin
            Encoded = nquic_transport:encode(Params),
            {ok, Decoded} = nquic_transport:decode(Encoded, client),
            transport_params_equal(Params, Decoded)
        end
    ).

prop_varint_roundtrip() ->
    ?FORALL(
        Val,
        varint(),
        begin
            Encoded = nquic_varint:encode(Val),
            {ok, Decoded, <<>>} = nquic_varint:decode(Encoded),
            Val =:= Decoded
        end
    ).

prop_varint_size() ->
    ?FORALL(
        Val,
        varint(),
        begin
            Encoded = nquic_varint:encode(Val),
            Size = byte_size(Encoded),
            ExpectedSize =
                if
                    Val =< 63 -> 1;
                    Val =< 16383 -> 2;
                    Val =< 1073741823 -> 4;
                    true -> 8
                end,
            Size =:= ExpectedSize
        end
    ).

pto_monotonic_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(200, prop_pto_monotonic())))}.

recv_credit_bounded_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(500, prop_recv_credit_bounded())))}.

rfc_bytes_in_flight(State) ->
    lists:sum([
        Size
     || #sent_packet{size = Size, frames = Frames} <- nquic_loss:get_sent_packets(State),
        rfc_in_flight(Frames)
    ]).

rfc_in_flight(Frames) ->
    lists:any(
        fun
            (#ack{}) -> false;
            (#connection_close{}) -> false;
            (_) -> true
        end,
        Frames
    ).

rr_spread_holds([], _Bound, _Drained, _State) ->
    true;
rr_spread_holds([Limit | Rest], Bound, Drained, State) ->
    {Frames, State1} = nquic_send_round_robin_tests:drain_round(Limit, State),
    Drained1 = lists:foldl(
        fun(#stream{stream_id = Id, offset = Off, length = Len}, A) ->
            Size = nquic_protocol_streams_send:stream_frame_size(Id, Off, Len),
            A#{Id := maps:get(Id, A) + Size}
        end,
        Drained,
        Frames
    ),
    Octets = maps:values(Drained1),
    case lists:max(Octets) - lists:min(Octets) =< Bound of
        true -> rr_spread_holds(Rest, Bound, Drained1, State1);
        false -> false
    end.

send_round_robin_spread_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(300, prop_send_round_robin_spread())))}.

shuffled_chunks(N, Size) ->
    Chunks = [
        {I * Size, list_to_binary([(I * Size + J) band 255 || J <- lists:seq(0, Size - 1)])}
     || I <- lists:seq(0, N - 1)
    ],
    ?LET(
        Tagged,
        [{int(0, 1 bsl 30), C} || C <- Chunks],
        [C || {_, C} <- lists:keysort(1, Tagged)]
    ).

small_binary() ->
    ?LET(
        Len,
        int(0, 100),
        binary(Len)
    ).

space_clear_in_flight_op() ->
    oneof([
        {send, oneof([initial, handshake, application]), int(100, 1500), bool()},
        {clear, oneof([initial, handshake])}
    ]).

space_clear_in_flight_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(300, prop_space_clear_in_flight())))}.

stream_credit_held_bounded_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(500, prop_stream_credit_held_bounded())))}.

stream_frame() ->
    ?LET(
        {StreamId, Offset, Fin, Data},
        {stream_id(), varint(), bool(), small_binary()},
        #stream{
            stream_id = StreamId,
            offset = Offset,
            length = byte_size(Data),
            fin = Fin,
            data = Data
        }
    ).

stream_id() ->
    ?LET(
        {Base, Type},
        {int(0, 16#FFFFFFF), int(0, 3)},
        Base * 4 + Type
    ).

stream_recv_buffer_permutation_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(200, prop_stream_recv_buffer_permutation())))}.

transport_params() ->
    ?LET(
        {MaxIdle, MaxUdp, MaxData, MaxStreamBidiL, MaxStreamBidiR, MaxStreamUni, MaxBidi, MaxUni,
            AckDelay, MaxAckDelay, DisableMigration, ActiveCidLimit, InitSCIDLen},
        {
            int(1, 300000),
            int(1200, 65527),
            int(1, 16#FFFFFFFF),
            int(1, 16#FFFFFFFF),
            int(1, 16#FFFFFFFF),
            int(1, 16#FFFFFFFF),
            int(1, 16#FFFF),
            int(1, 16#FFFF),
            int(1, 20),
            int(1, 16383),
            bool(),
            int(2, 8),
            int(4, 20)
        },
        #transport_params{
            max_idle_timeout = MaxIdle,
            max_udp_payload_size = MaxUdp,
            initial_max_data = MaxData,
            initial_max_stream_data_bidi_local = MaxStreamBidiL,
            initial_max_stream_data_bidi_remote = MaxStreamBidiR,
            initial_max_stream_data_uni = MaxStreamUni,
            initial_max_streams_bidi = MaxBidi,
            initial_max_streams_uni = MaxUni,
            ack_delay_exponent = AckDelay,
            max_ack_delay = MaxAckDelay,
            disable_active_migration = DisableMigration,
            active_connection_id_limit = ActiveCidLimit,
            initial_source_connection_id = crypto:strong_rand_bytes(InitSCIDLen)
        }
    ).

transport_params_equal(P1, P2) ->
    P1#transport_params.max_idle_timeout =:= P2#transport_params.max_idle_timeout andalso
        P1#transport_params.max_udp_payload_size =:= P2#transport_params.max_udp_payload_size andalso
        P1#transport_params.initial_max_data =:= P2#transport_params.initial_max_data andalso
        P1#transport_params.initial_max_stream_data_bidi_local =:=
            P2#transport_params.initial_max_stream_data_bidi_local andalso
        P1#transport_params.initial_max_stream_data_bidi_remote =:=
            P2#transport_params.initial_max_stream_data_bidi_remote andalso
        P1#transport_params.initial_max_stream_data_uni =:=
            P2#transport_params.initial_max_stream_data_uni andalso
        P1#transport_params.initial_max_streams_bidi =:=
            P2#transport_params.initial_max_streams_bidi andalso
        P1#transport_params.initial_max_streams_uni =:= P2#transport_params.initial_max_streams_uni andalso
        P1#transport_params.ack_delay_exponent =:= P2#transport_params.ack_delay_exponent andalso
        P1#transport_params.max_ack_delay =:= P2#transport_params.max_ack_delay andalso
        P1#transport_params.disable_active_migration =:=
            P2#transport_params.disable_active_migration andalso
        P1#transport_params.active_connection_id_limit =:=
            P2#transport_params.active_connection_id_limit.

transport_params_roundtrip_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(200, prop_transport_params_roundtrip())))}.

varint() ->
    ?LET(
        Bits,
        int(0, 62),
        ?LET(
            Val,
            int(0, (1 bsl Bits) - 1),
            Val
        )
    ).

varint_1byte() -> int(0, 63).

varint_roundtrip_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(1000, prop_varint_roundtrip())))}.

varint_size_prop_test_() ->
    {timeout, 60, ?_assert(triq:check(triq:numtests(1000, prop_varint_size())))}.

weighted_op_kind([]) -> send;
weighted_op_kind(_) -> oneof([send, send, ack]).
