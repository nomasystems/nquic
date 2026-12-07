-module(nquic_bounded_flush_tests).

-include_lib("eunit/include/eunit.hrl").
-include("nquic_conn.hrl").
-include("nquic_frame.hrl").
-include("nquic_loss.hrl").

-define(FRAME_BYTES, 1000).
-define(QUEUED_BYTES, (1 bsl 20)).
-define(LIMIT, 131072).
-define(GROWN_CWND, (2 * ?QUEUED_BYTES)).
-define(ROUND_US, 1_000_000).
-define(ROOM_BELOW_ONE_PACKET, 300).

flush_limit_bounds_queued_frames_test() ->
    {State0, _} = queued_frames_state(?QUEUED_BYTES, unpaced),
    {ok, [_ | _], State1, _} = nquic_protocol:flush(State0, ?LIMIT),
    Sent = in_flight_bytes(State1),
    ?assert(Sent > 0),
    ?assert(Sent =< ?LIMIT),
    ?assert(nquic_protocol:has_send_pending(State1)).

flush_limit_bounds_stream_drain_test() ->
    State0 = buffered_stream_state(?QUEUED_BYTES),
    {ok, [_ | _], State1, _} = nquic_protocol:flush(State0, ?LIMIT),
    Sent = in_flight_bytes(State1),
    ?assert(Sent > 0),
    ?assert(Sent =< ?LIMIT),
    ?assert(nquic_protocol:has_send_pending(State1)).

repeated_limited_flushes_send_everything_test() ->
    {State0, _} = queued_frames_state(?QUEUED_BYTES, unpaced),
    {Rounds, State1} = flush_until_done(State0, 0),
    ?assert(Rounds >= ?QUEUED_BYTES div ?LIMIT),
    ?assertNot(nquic_protocol:has_send_pending(State1)),
    ?assertEqual([], (State1#conn_state.flow)#conn_flow.pending_app_frames),
    ?assert(in_flight_bytes(State1) >= ?QUEUED_BYTES).

unlimited_flush_sends_up_to_the_window_test() ->
    {State0, _} = queued_frames_state(?QUEUED_BYTES, unpaced),
    {ok, [_ | _], State1, _} = nquic_protocol:flush(State0),
    ?assert(in_flight_bytes(State1) >= ?QUEUED_BYTES),
    ?assertNot(nquic_protocol:has_send_pending(State1)).

no_send_pending_with_a_full_window_test() ->
    {State0, _} = queued_frames_state(?QUEUED_BYTES, unpaced),
    LS = State0#conn_state.loss_state,
    Room = nquic_loss:get_cwnd(LS) + ?FRAME_BYTES,
    Full = State0#conn_state{
        loss_state = take_room(LS, State0#conn_state.app_next_pn, Room)
    },
    ?assertNot(nquic_protocol:has_send_pending(Full)).

no_send_pending_when_nothing_is_queued_test() ->
    {State0, _} = queued_frames_state(0, unpaced),
    ?assertNot(nquic_protocol:has_send_pending(State0)).

lib_flush_sends_every_chunk_test() ->
    {State0, NextPN} = queued_frames_state(?QUEUED_BYTES, unpaced),
    {State1, _Timers} = lib_flush(State0),
    ?assertEqual([], (State1#conn_state.flow)#conn_flow.pending_app_frames),
    ?assert(in_flight_bytes(State1) >= ?QUEUED_BYTES),
    Stamps = lists:usort([
        T
     || #sent_packet{packet_number = PN, time_sent = T} <-
            nquic_loss:get_sent_packets(State1#conn_state.loss_state),
        PN >= NextPN
    ]),
    ?assert(length(Stamps) >= ?QUEUED_BYTES div ?LIMIT).

lib_flush_stops_at_the_pacer_test() ->
    {State0, _} = queued_frames_state(?QUEUED_BYTES, paced),
    ?assertEqual(pass, nquic_loss:pacer_check(State0#conn_state.loss_state, now_us())),
    {State1, Timers} = lib_flush(State0),
    Sent = in_flight_bytes(State1),
    ?assert(Sent > 0),
    ?assert(Sent =< ?LIMIT),
    ?assert(nquic_protocol:has_send_pending(State1)),
    ?assert(maps:is_key(pace, Timers)).

lib_flush_ends_with_room_below_one_packet_test() ->
    {State0, NextPN} = queued_frames_state(?QUEUED_BYTES, unpaced),
    LS = State0#conn_state.loss_state,
    Room = nquic_loss:get_cwnd(LS) - ?ROOM_BELOW_ONE_PACKET,
    State1 = State0#conn_state{
        loss_state = take_room(LS, NextPN, Room),
        app_next_pn = NextPN + Room div ?FRAME_BYTES + 1,
        pending_ack_count = 1,
        pn_spaces = #{
            application => #{
                next_pn => NextPN, largest_received => 3, received_ranges => [{3, 0}]
            }
        }
    },
    ?assert(nquic_protocol:has_send_pending(State1)),
    {State2, _Timers} = lib_flush(State1),
    ?assertEqual(0, State2#conn_state.pending_ack_count),
    ?assertEqual(in_flight_bytes(State1), in_flight_bytes(State2)),
    ?assertEqual(
        (State1#conn_state.flow)#conn_flow.queued_app_send_bytes,
        (State2#conn_state.flow)#conn_flow.queued_app_send_bytes
    ),
    ?assertMatch({ok, #conn_state{}}, nquic_protocol:flush(State2, ?LIMIT)).

lib_flush(State) ->
    {ok, Sink} = nquic_socket:open(0, #{}),
    {ok, SinkAddr} = socket:sockname(Sink),
    {ok, Socket} = nquic_socket:open(0, #{}),
    Ctx0 = nquic_ctx:set_connected(
        nquic_ctx:new(State#conn_state{peer = SinkAddr}, Socket, SinkAddr, undefined),
        false
    ),
    {ok, Ctx1} = nquic_lib:flush(Ctx0),
    Timers = nquic_ctx:timers(Ctx1),
    _ = [erlang:cancel_timer(Ref) || Ref <- maps:values(Timers)],
    ok = socket:close(Socket),
    ok = socket:close(Sink),
    {nquic_lib:ctx_state(Ctx1), Timers}.

flush_until_done(State, Rounds) ->
    case nquic_protocol:flush(State, ?LIMIT) of
        {ok, [_ | _], State1, _} ->
            ?assert(in_flight_bytes(State1) - in_flight_bytes(State) =< ?LIMIT),
            case nquic_protocol:has_send_pending(State1) of
                true -> flush_until_done(State1, Rounds + 1);
                false -> {Rounds + 1, State1}
            end
    end.

queued_frames_state(Bytes, Pacing) ->
    {State0, NextPN} = grown_state(Pacing),
    Frames = [
        #stream{
            stream_id = 0,
            offset = Offset,
            length = ?FRAME_BYTES,
            data = binary:copy(<<0>>, ?FRAME_BYTES)
        }
     || Offset <- lists:seq(0, Bytes - 1, ?FRAME_BYTES)
    ],
    State1 = lists:foldl(
        fun(Frame, Acc) ->
            {ok, Acc1} = nquic_protocol_send_queues:queue_app_frame(Frame, Acc),
            Acc1
        end,
        State0,
        Frames
    ),
    {State1, NextPN}.

buffered_stream_state(Bytes) ->
    {State0, _} = grown_state(unpaced),
    Stream = #stream_state{
        stream_id = 0, type = bidi, send_state = ready, send_max_data = 2 * Bytes
    },
    State1 = State0#conn_state{
        flow = (State0#conn_state.flow)#conn_flow{remote_max_data = 2 * Bytes},
        streams_state = #conn_streams{streams = #{0 => Stream}, next_bidi_stream = 4}
    },
    {ok, State2} = nquic_protocol:send_stream(0, binary:copy(<<0>>, Bytes), nofin, State1),
    State2.

grown_state(Pacing) ->
    Secret = crypto:strong_rand_bytes(32),
    {K, IV, HP} = nquic_keys:derive_packet_protection(Secret, aes_128_gcm, 1),
    {_, _, Rounds} = grow(Pacing, 0, 0),
    {LS, NextPN, Rounds} = grow(Pacing, now_us() - Rounds * ?ROUND_US, 0),
    {
        #conn_state{
            role = client,
            version = 1,
            dcid = <<1, 2, 3, 4, 5, 6, 7, 8>>,
            scid = <<9, 10, 11, 12, 13, 14, 15, 16>>,
            crypto = #conn_crypto{
                cipher = aes_128_gcm,
                key_phase = false,
                app_send_keys = nquic_keys:make_role_keys(aes_128_gcm, K, IV, HP),
                keys = #{}
            },
            app_next_pn = NextPN,
            pn_spaces = #{application => #{next_pn => NextPN}},
            loss_state = LS,
            path = #conn_path_mgmt{address_validated = true},
            flow = #conn_flow{},
            streams_state = #conn_streams{}
        },
        NextPN
    }.

grow(unpaced, Start, PN) ->
    grow_rounds(nquic_loss:init(cubic), PN, Start, 0, ?GROWN_CWND);
grow(paced, Start, PN) ->
    {LS0, PN0, Rounds0} =
        grow_rounds(nquic_loss:init(newreno, #{enabled => true}), PN, Start, 0, ?QUEUED_BYTES),
    T0 = Start + Rounds0 * ?ROUND_US,
    Lossy = 200,
    LS1 = send_packets(LS0, PN0, Lossy, T0),
    {ok, LS2, _, [_ | _]} = nquic_loss:on_ack_received(
        LS1, application, [{PN0 + 10, PN0 + Lossy - 1}], 0, T0 + ?ROUND_US, 0
    ),
    {LS3, PN1} = round_trip(LS2, PN0 + Lossy, now_us() + 1),
    {LS3, PN1, Rounds0 + 1}.

grow_rounds(LS, PN, Time, Rounds, Target) ->
    case nquic_loss:get_cwnd(LS) >= Target of
        true ->
            {LS, PN, Rounds};
        false ->
            {LS1, PN1} = round_trip(LS, PN, Time),
            grow_rounds(LS1, PN1, Time + ?ROUND_US, Rounds + 1, Target)
    end.

round_trip(LS, PN, Time) ->
    Count = nquic_loss:get_cwnd(LS) div ?FRAME_BYTES,
    Sent = send_packets(LS, PN, Count, Time),
    {ok, Acked, _, []} = nquic_loss:on_ack_received(
        Sent, application, [{PN, PN + Count - 1}], 0, Time + ?ROUND_US, 0
    ),
    {Acked, PN + Count}.

take_room(LS, PN, Bytes) ->
    Now = now_us(),
    Full = send_packets(LS, PN, Bytes div ?FRAME_BYTES, Now),
    case Bytes rem ?FRAME_BYTES of
        0 ->
            Full;
        Rest ->
            nquic_loss:on_packet_sent(
                Full, application, PN + Bytes div ?FRAME_BYTES, stream_frames(), Now, Rest
            )
    end.

send_packets(LS, PN, Count, Time) ->
    lists:foldl(
        fun(N, Acc) ->
            nquic_loss:on_packet_sent(Acc, application, N, stream_frames(), Time, ?FRAME_BYTES)
        end,
        LS,
        lists:seq(PN, PN + Count - 1)
    ).

stream_frames() ->
    [#stream{stream_id = 0, offset = 0, length = 0, data = <<>>}].

in_flight_bytes(State) ->
    nquic_loss:get_bytes_in_flight(State#conn_state.loss_state).

now_us() ->
    erlang:monotonic_time(microsecond).
