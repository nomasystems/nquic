-module(nquic_recv_credit_tests).

-include_lib("eunit/include/eunit.hrl").

-include("nquic_conn.hrl").
-include("nquic_frame.hrl").
-include("nquic_packet.hrl").
-include("nquic_varint.hrl").

-define(PEER_BIDI, 0).
-define(PEER_BIDI_2, 4).
-define(PEER_UNI, 2).
-define(LOCAL_UNI, 3).
-define(CONN_WINDOW, 16384).
-define(STREAM_WINDOW, 4096).
-define(LARGE, (1 bsl 20)).

no_grant_on_arrival_test() ->
    State = arrive(?PEER_BIDI, 0, ?STREAM_WINDOW, false, state(#{})),
    ?assertEqual([], window_frames(State)),
    ?assertEqual(?STREAM_WINDOW, (stream(?PEER_BIDI, State))#stream_state.recv_window),
    ?assertEqual(?CONN_WINDOW, local_max_data(State)).

stream_grant_on_read_test() ->
    State = arrive(?PEER_BIDI, 0, ?STREAM_WINDOW, false, state(#{})),
    {ok, Data, false, State1} = nquic_protocol:read_stream(?PEER_BIDI, State),
    ?assertEqual(?STREAM_WINDOW, byte_size(Data)),
    ?assertEqual(
        [#max_stream_data{stream_id = ?PEER_BIDI, max_stream_data = 2 * ?STREAM_WINDOW}],
        window_frames(State1)
    ).

small_read_keeps_half_window_test() ->
    Len = ?STREAM_WINDOW div 2,
    State = arrive(?PEER_BIDI, 0, Len, false, state(#{})),
    {ok, _, false, State1} = nquic_protocol:read_stream(?PEER_BIDI, State),
    ?assertEqual([], window_frames(State1)).

stream_window_bounds_unread_data_test() ->
    State = arrive(?PEER_BIDI, 0, ?STREAM_WINDOW, false, state(#{})),
    Frame = stream_frame(?PEER_BIDI, ?STREAM_WINDOW, 1, false),
    ?assertMatch(
        {error, {transport_error, flow_control_error}, _},
        nquic_protocol_recv:handle_frame(Frame, header(), State)
    ).

conn_grant_on_read_test() ->
    State0 = state(#{conn_window => 8192, stream_window => ?LARGE}),
    State1 = arrive(?PEER_BIDI_2, 0, 4096, false, arrive(?PEER_BIDI, 0, 4096, false, State0)),
    ?assertEqual([], window_frames(State1)),
    {ok, _, false, State2} = nquic_protocol:read_stream(?PEER_BIDI, State1),
    ?assertEqual([], max_data_frames(State2)),
    {ok, _, false, State3} = nquic_protocol:read_stream(?PEER_BIDI_2, State2),
    ?assertEqual([#max_data{max_data = 16384}], max_data_frames(State3)).

conn_window_bounds_unread_data_test() ->
    State0 = state(#{conn_window => 8192, stream_window => ?LARGE}),
    State1 = arrive(?PEER_BIDI_2, 0, 4096, false, arrive(?PEER_BIDI, 0, 4096, false, State0)),
    Frame = stream_frame(?PEER_BIDI, 4096, 1, false),
    ?assertMatch(
        {error, {transport_error, flow_control_error}, _},
        nquic_protocol_recv:handle_frame(Frame, header(), State1)
    ).

no_stream_grant_after_fin_test() ->
    State = arrive(?PEER_BIDI, 0, ?STREAM_WINDOW, true, state(#{})),
    {ok, _, true, State1} = nquic_protocol:read_stream(?PEER_BIDI, State),
    ?assertEqual([], max_stream_data_frames(State1)).

data_blocked_at_limit_grants_nothing_test() ->
    State = handle(#data_blocked{limit = ?CONN_WINDOW}, state(#{})),
    ?assertEqual([], window_frames(State)),
    ?assertEqual(?CONN_WINDOW, local_max_data(State)).

data_blocked_below_limit_resends_limit_test() ->
    State = handle(#data_blocked{limit = ?CONN_WINDOW - 1}, state(#{})),
    ?assertEqual([#max_data{max_data = ?CONN_WINDOW}], window_frames(State)),
    ?assertEqual(?CONN_WINDOW, local_max_data(State)).

stream_data_blocked_at_limit_grants_nothing_test() ->
    State0 = arrive(?PEER_BIDI, 0, 1, false, state(#{})),
    Frame = #stream_data_blocked{stream_id = ?PEER_BIDI, limit = ?STREAM_WINDOW},
    State = handle(Frame, State0),
    ?assertEqual([], window_frames(State)),
    ?assertEqual(?STREAM_WINDOW, (stream(?PEER_BIDI, State))#stream_state.recv_window).

stream_data_blocked_below_limit_resends_limit_test() ->
    State0 = arrive(?PEER_BIDI, 0, ?STREAM_WINDOW, false, state(#{})),
    {ok, _, false, State1} = nquic_protocol:read_stream(?PEER_BIDI, State0),
    State2 = clear_frames(State1),
    Frame = #stream_data_blocked{stream_id = ?PEER_BIDI, limit = ?STREAM_WINDOW},
    State = handle(Frame, State2),
    ?assertEqual(
        [#max_stream_data{stream_id = ?PEER_BIDI, max_stream_data = 2 * ?STREAM_WINDOW}],
        window_frames(State)
    ).

data_blocked_near_varint_max_does_not_overflow_test() ->
    State = handle(#data_blocked{limit = ?VARINT_MAX}, state(#{})),
    ?assert(lists:all(fun encodes/1, window_frames(State))).

stream_data_blocked_near_varint_max_does_not_overflow_test() ->
    State0 = arrive(?PEER_BIDI, 0, 1, false, state(#{})),
    Frame = #stream_data_blocked{stream_id = ?PEER_BIDI, limit = ?VARINT_MAX},
    State = handle(Frame, State0),
    ?assert(lists:all(fun encodes/1, window_frames(State))).

grant_is_clamped_at_varint_max_test() ->
    Near = ?VARINT_MAX - 100,
    Stream0 = stream(?PEER_BIDI, arrive(?PEER_BIDI, 0, 1, false, state(#{}))),
    Stream = Stream0#stream_state{
        recv_offset = Near,
        recv_max_offset = Near,
        recv_consumed = Near,
        recv_window = Near + 10
    },
    {ok, Stream1, Frame} = nquic_flow:maybe_update_stream_window(Stream, ?VARINT_MAX),
    ?assertEqual(?VARINT_MAX, Stream1#stream_state.recv_window),
    ?assert(encodes(Frame)).

reset_returns_unread_credit_test() ->
    State0 = state(#{conn_window => 8192, stream_window => ?LARGE}),
    State1 = arrive(?PEER_BIDI, 0, 8192, false, State0),
    ?assertEqual([], max_data_frames(State1)),
    Reset = #reset_stream{stream_id = ?PEER_BIDI, app_error_code = 1, final_size = 8192},
    State2 = handle(Reset, State1),
    ?assertEqual([#max_data{max_data = 16384}], max_data_frames(State2)).

reset_returns_credit_up_to_final_size_test() ->
    State0 = state(#{conn_window => 8192, stream_window => ?LARGE}),
    State1 = arrive(?PEER_BIDI, 0, 2048, false, State0),
    Reset = #reset_stream{stream_id = ?PEER_BIDI, app_error_code = 1, final_size = 6144},
    State2 = handle(Reset, State1),
    ?assertEqual([#max_data{max_data = 6144 + 8192}], max_data_frames(State2)).

reset_of_unseen_stream_returns_credit_test() ->
    State0 = state(#{conn_window => 8192, stream_window => ?LARGE}),
    Reset = #reset_stream{stream_id = ?PEER_BIDI, app_error_code = 1, final_size = 8192},
    State1 = handle(Reset, State0),
    ?assertEqual([#max_data{max_data = 16384}], max_data_frames(State1)).

stop_sending_queues_frame_and_drops_buffer_test() ->
    State0 = arrive(?PEER_BIDI, 0, 1000, false, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State0),
    ?assertEqual(
        [#stop_sending{stream_id = ?PEER_BIDI, app_error_code = 7}],
        frames(stop_sending, State1)
    ),
    ?assertEqual(0, (stream(?PEER_BIDI, State1))#stream_state.app_buffer_size),
    ?assertEqual({error, no_data}, nquic_protocol:read_stream(?PEER_BIDI, State1)).

stop_sending_returns_buffered_credit_test() ->
    State0 = state(#{conn_window => 8192, stream_window => ?LARGE}),
    State1 = arrive(?PEER_BIDI, 0, 6000, false, State0),
    {ok, State2} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State1),
    ?assertEqual([#max_data{max_data = 6000 + 8192}], max_data_frames(State2)).

stop_sending_counts_later_data_test() ->
    State0 = state(#{conn_window => 8192, stream_window => ?LARGE}),
    State1 = arrive(?PEER_BIDI, 0, 1000, false, State0),
    {ok, State2} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State1),
    ?assertEqual([], max_data_frames(State2)),
    {ok, Events, State3} = nquic_protocol_recv:handle_frame(
        stream_frame(?PEER_BIDI, 1000, 5000, false), header(), State2
    ),
    ?assertEqual([], Events),
    ?assertEqual(0, (stream(?PEER_BIDI, State3))#stream_state.app_buffer_size),
    ?assertEqual([#max_data{max_data = 6000 + 8192}], max_data_frames(State3)).

stop_sending_counts_out_of_order_data_test() ->
    State0 = state(#{conn_window => 8192, stream_window => ?LARGE}),
    State1 = arrive(?PEER_BIDI, 4000, 2000, false, State0),
    {ok, State2} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State1),
    ?assertEqual([#max_data{max_data = 6000 + 8192}], max_data_frames(State2)),
    ?assertEqual(0, gb_trees:size((stream(?PEER_BIDI, State2))#stream_state.recv_buffer)).

stopped_stream_reclaimed_on_fin_test() ->
    State0 = arrive(?PEER_UNI, 0, 100, false, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_UNI, 7, State0),
    State2 = arrive(?PEER_UNI, 100, 100, true, State1),
    ?assertNot(maps:is_key(?PEER_UNI, streams(State2))),
    ?assert(nquic_protocol_streams_lifecycle:is_closed_stream(?PEER_UNI, State2)).

stopped_stream_reclaimed_on_reset_test() ->
    State0 = arrive(?PEER_UNI, 0, 100, false, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_UNI, 7, State0),
    Reset = #reset_stream{stream_id = ?PEER_UNI, app_error_code = 7, final_size = 300},
    State2 = handle(Reset, State1),
    ?assertNot(maps:is_key(?PEER_UNI, streams(State2))).

stop_sending_with_buffered_fin_reclaims_test() ->
    State0 = arrive(?PEER_UNI, 100, 100, true, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_UNI, 7, State0),
    ?assertNot(maps:is_key(?PEER_UNI, streams(State1))).

stop_sending_unknown_stream_test() ->
    ?assertEqual(
        {error, stream_not_found}, nquic_protocol:stop_sending(?PEER_BIDI, 7, state(#{}))
    ).

stop_sending_send_only_stream_test() ->
    {ok, ?LOCAL_UNI, State} = nquic_protocol:open_stream(#{type => uni}, state(#{})),
    ?assertEqual(
        {error, stream_state_error}, nquic_protocol:stop_sending(?LOCAL_UNI, 7, State)
    ).

stop_sending_twice_queues_one_frame_test() ->
    State0 = arrive(?PEER_BIDI, 0, 100, false, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State0),
    {ok, State2} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State1),
    ?assertEqual(1, length(frames(stop_sending, State2))).

stop_sending_after_fin_received_queues_no_frame_test() ->
    State0 = arrive(?PEER_BIDI, 0, 100, true, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State0),
    ?assertEqual([], frames(stop_sending, State1)).

lost_stop_sending_is_resent_test() ->
    State0 = arrive(?PEER_BIDI, 0, 100, false, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State0),
    Lost = #stop_sending{stream_id = ?PEER_BIDI, app_error_code = 7},
    State2 = nquic_protocol_send:handle_lost_frames([Lost], application, clear_frames(State1)),
    ?assertEqual([Lost], frames(stop_sending, State2)).

lost_stop_sending_dropped_after_fin_test() ->
    State0 = arrive(?PEER_BIDI, 0, 100, false, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State0),
    State2 = clear_frames(arrive(?PEER_BIDI, 100, 0, true, State1)),
    Lost = #stop_sending{stream_id = ?PEER_BIDI, app_error_code = 7},
    State3 = nquic_protocol_send:handle_lost_frames([Lost], application, State2),
    ?assertEqual([], frames(stop_sending, State3)).

statem_recv_returns_credit_test() ->
    State0 = arrive(?PEER_BIDI, 0, ?STREAM_WINDOW, false, state(#{})),
    From = {self(), make_ref()},
    {reply, {ok, _, nofin}, State1} = nquic_conn_streams:recv_stream(From, ?PEER_BIDI, State0),
    ?assertEqual(
        [#max_stream_data{stream_id = ?PEER_BIDI, max_stream_data = 2 * ?STREAM_WINDOW}],
        window_frames(State1)
    ).

statem_recv_waiter_returns_credit_test() ->
    State0 = state(#{}),
    From = {self(), make_ref()},
    SS = State0#conn_state.streams_state,
    State1 = State0#conn_state{
        streams_state = SS#conn_streams{recv_waiters = #{?PEER_BIDI => From}}
    },
    State2 = arrive(?PEER_BIDI, 0, ?STREAM_WINDOW, false, State1),
    State3 = nquic_conn_streams:maybe_notify_recv_waiter(?PEER_BIDI, State2),
    ?assertEqual(
        [#max_stream_data{stream_id = ?PEER_BIDI, max_stream_data = 2 * ?STREAM_WINDOW}],
        window_frames(State3)
    ).

window_of_one_refreshes_on_read_test() ->
    State0 = arrive(?PEER_BIDI, 0, 1, false, state(#{conn_window => 1, stream_window => 1})),
    {ok, <<"a">>, false, State1} = nquic_protocol:read_stream(?PEER_BIDI, State0),
    ?assertEqual(
        [
            #max_data{max_data = 2},
            #max_stream_data{stream_id = ?PEER_BIDI, max_stream_data = 2}
        ],
        window_frames(State1)
    ).

odd_window_refreshes_below_half_test() ->
    State0 = arrive(?PEER_BIDI, 0, 2, false, state(#{conn_window => 1 bsl 20, stream_window => 3})),
    {ok, _, false, State1} = nquic_protocol:read_stream(?PEER_BIDI, State0),
    ?assertEqual(
        [#max_stream_data{stream_id = ?PEER_BIDI, max_stream_data = 5}],
        max_stream_data_frames(State1)
    ).

no_grant_past_varint_max_test() ->
    Stream = #stream_state{
        stream_id = ?PEER_BIDI,
        recv_window = ?VARINT_MAX,
        recv_consumed = ?VARINT_MAX - 10
    },
    ?assertEqual(false, nquic_flow:maybe_update_stream_window(Stream, ?VARINT_MAX)).

stopped_stream_fin_below_received_is_final_size_error_test() ->
    State0 = arrive(?PEER_BIDI, 0, 1000, false, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State0),
    ?assertMatch(
        {error, {stream_error, final_size_error}, _},
        nquic_protocol_recv:handle_frame(stream_frame(?PEER_BIDI, 0, 500, true), header(), State1)
    ).

stopped_stream_data_past_final_size_is_error_test() ->
    State0 = arrive(?PEER_BIDI, 0, 100, true, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State0),
    ?assertEqual(size_known, (stream(?PEER_BIDI, State1))#stream_state.recv_state),
    ?assertMatch(
        {error, {stream_error, final_size_error}, _},
        nquic_protocol_recv:handle_frame(stream_frame(?PEER_BIDI, 100, 10, false), header(), State1)
    ),
    State2 = arrive(?PEER_BIDI, 0, 100, true, State1),
    ?assertEqual(0, (stream(?PEER_BIDI, State2))#stream_state.app_buffer_size).

stopped_stream_after_reset_ignores_data_test() ->
    State0 = arrive(?PEER_BIDI, 0, 100, false, state(#{})),
    {ok, State1} = nquic_protocol:stop_sending(?PEER_BIDI, 7, State0),
    Reset = #reset_stream{stream_id = ?PEER_BIDI, app_error_code = 7, final_size = 200},
    State2 = handle(Reset, State1),
    ?assertEqual(reset_recvd, (stream(?PEER_BIDI, State2))#stream_state.recv_state),
    State3 = arrive(?PEER_BIDI, 100, 100, false, State2),
    ?assertEqual(0, (stream(?PEER_BIDI, State3))#stream_state.app_buffer_size),
    ?assertEqual(local_max_data(State2), local_max_data(State3)).

stop_recv_keeps_terminal_recv_states_test_() ->
    [
        ?_assertEqual(
            RecvState,
            (nquic_stream_statem:stop_recv(#stream_state{stream_id = 0, recv_state = RecvState}))#stream_state.recv_state
        )
     || RecvState <- [size_known, data_recvd, reset_recvd, data_read, reset_read]
    ].

state(Opts) ->
    ConnWindow = maps:get(conn_window, Opts, ?CONN_WINDOW),
    StreamWindow = maps:get(stream_window, Opts, ?STREAM_WINDOW),
    Local = #transport_params{
        initial_max_data = ConnWindow,
        initial_max_stream_data_bidi_local = StreamWindow,
        initial_max_stream_data_bidi_remote = StreamWindow,
        initial_max_stream_data_uni = StreamWindow,
        initial_max_streams_bidi = 100,
        initial_max_streams_uni = 100
    },
    Conn = #conn_state{
        role = server,
        dcid = <<1, 2, 3, 4>>,
        local_params = Local,
        remote_params = #transport_params{
            initial_max_data = ?LARGE,
            initial_max_stream_data_uni = ?LARGE,
            initial_max_streams_uni = 100
        },
        loss_state = nquic_loss:init(),
        streams_state = #conn_streams{next_bidi_stream = 1, next_uni_stream = ?LOCAL_UNI}
    },
    nquic_flow:init_conn_limits(Conn).

arrive(StreamID, Offset, Len, Fin, State) ->
    handle(stream_frame(StreamID, Offset, Len, Fin), State).

handle(Frame, State) ->
    {ok, _, State1} = nquic_protocol_recv:handle_frame(Frame, header(), State),
    State1.

stream_frame(StreamID, Offset, Len, Fin) ->
    #stream{
        stream_id = StreamID,
        offset = Offset,
        length = Len,
        fin = Fin,
        data = binary:copy(<<"a">>, Len)
    }.

header() ->
    #short_header{dcid = <<>>, packet_number = 0}.

streams(#conn_state{streams_state = #conn_streams{streams = Streams}}) ->
    Streams.

stream(StreamID, State) ->
    maps:get(StreamID, streams(State)).

local_max_data(#conn_state{flow = #conn_flow{local_max_data = Max}}) ->
    Max.

clear_frames(#conn_state{flow = Flow} = State) ->
    State#conn_state{flow = Flow#conn_flow{pending_app_frames = []}}.

frames(Type, #conn_state{flow = #conn_flow{pending_app_frames = Frames}}) ->
    [F || F <- lists:reverse(Frames), element(1, F) =:= Type].

max_data_frames(State) ->
    frames(max_data, State).

max_stream_data_frames(State) ->
    frames(max_stream_data, State).

window_frames(State) ->
    max_data_frames(State) ++ max_stream_data_frames(State).

encodes(Frame) ->
    iolist_size(nquic_frame:encode(Frame)) > 0.
