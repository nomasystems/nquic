-module(nquic_flow_tests).
-include_lib("eunit/include/eunit.hrl").
-include_lib("nquic/src/nquic_conn.hrl").
-include_lib("nquic/src/nquic_frame.hrl").
-include_lib("nquic/src/nquic_packet.hrl").
-include_lib("nquic/src/nquic_transport.hrl").
init_stream_limits_test() ->
    Local = #transport_params{
        initial_max_stream_data_bidi_local = 1000,
        initial_max_stream_data_bidi_remote = 2000,
        initial_max_stream_data_uni = 3000
    },
    Remote = #transport_params{
        initial_max_stream_data_bidi_local = 4000,
        initial_max_stream_data_bidi_remote = 5000,
        initial_max_stream_data_uni = 6000
    },
    ConnState = #conn_state{
        local_params = Local,
        remote_params = Remote,
        role = client
    },

    S0 = #stream_state{stream_id = 0},
    S0_Init = nquic_flow:init_stream_limits(S0, ConnState, bidi),
    ?assertEqual(5000, S0_Init#stream_state.send_max_data),
    ?assertEqual(1000, S0_Init#stream_state.recv_window),

    S1 = #stream_state{stream_id = 1},
    S1_Init = nquic_flow:init_stream_limits(S1, ConnState, bidi),
    ?assertEqual(4000, S1_Init#stream_state.send_max_data),
    ?assertEqual(2000, S1_Init#stream_state.recv_window).

recv_data_test() ->
    ConnState = #conn_state{
        flow = #conn_flow{data_received = 0, local_max_data = 1000000}
    },
    StreamState = #stream_state{stream_id = 0, recv_max_offset = 0, recv_window = 1000000},

    {ok, C1, S1} = nquic_flow:on_stream_data_received(ConnState, StreamState, 0, 100),
    ?assertEqual(100, (C1#conn_state.flow)#conn_flow.data_received),
    ?assertEqual(100, S1#stream_state.recv_max_offset),

    {ok, C2, S2} = nquic_flow:on_stream_data_received(C1, S1, 50, 100),
    ?assertEqual(150, (C2#conn_state.flow)#conn_flow.data_received),
    ?assertEqual(150, S2#stream_state.recv_max_offset).

window_update_test() ->
    Window = 1000,
    ConnState = #conn_state{
        flow = #conn_flow{local_max_data = 1000, data_received = 1000, data_consumed = 400}
    },
    ?assertEqual(false, nquic_flow:maybe_update_conn_window(ConnState, Window)),

    Flow0 = ConnState#conn_state.flow,
    ConnState2 = ConnState#conn_state{flow = Flow0#conn_flow{data_consumed = 600}},
    {ok, NewConn, Frame} = nquic_flow:maybe_update_conn_window(ConnState2, Window),
    ?assertEqual(1600, (NewConn#conn_state.flow)#conn_flow.local_max_data),
    ?assertMatch(#max_data{max_data = 1600}, Frame).

-define(WINDOW_BIDI_LOCAL, 8192).
-define(WINDOW_BIDI_REMOTE, 4096).
-define(WINDOW_UNI, 2048).

stream_window_cases() ->
    [
        {peer_bidi, 0, ?WINDOW_BIDI_REMOTE},
        {local_bidi, 1, ?WINDOW_BIDI_LOCAL},
        {peer_uni, 2, ?WINDOW_UNI}
    ].

refresh_on_read_uses_stream_type_window_test_() ->
    [
        {atom_to_list(Name), ?_test(assert_refresh_on_read(StreamID, Window))}
     || {Name, StreamID, Window} <- stream_window_cases()
    ].

stream_data_blocked_resends_stream_type_window_test_() ->
    [
        {atom_to_list(Name), ?_test(assert_resend_on_blocked(StreamID, Window))}
     || {Name, StreamID, Window} <- stream_window_cases()
    ].

assert_refresh_on_read(StreamID, Window) ->
    Len = Window div 2 + 1,
    Frame = #stream{
        stream_id = StreamID, offset = 0, length = Len, data = binary:copy(<<"a">>, Len)
    },
    {ok, _, State} = nquic_protocol_recv:handle_frame(Frame, header(), window_state(StreamID)),
    ?assertEqual([], max_stream_data_frames(State)),
    {ok, _, false, State1} = nquic_protocol:read_stream(StreamID, State),
    ?assertEqual(
        [#max_stream_data{stream_id = StreamID, max_stream_data = Len + Window}],
        max_stream_data_frames(State1)
    ).

assert_resend_on_blocked(StreamID, Window) ->
    Frame = #stream_data_blocked{stream_id = StreamID, limit = Window - 1},
    {ok, _, State} = nquic_protocol_recv:handle_frame(Frame, header(), window_state(StreamID)),
    ?assertEqual(
        [#max_stream_data{stream_id = StreamID, max_stream_data = Window}],
        max_stream_data_frames(State)
    ).

window_state(StreamID) ->
    Local = #transport_params{
        initial_max_data = 1 bsl 20,
        initial_max_stream_data_bidi_local = ?WINDOW_BIDI_LOCAL,
        initial_max_stream_data_bidi_remote = ?WINDOW_BIDI_REMOTE,
        initial_max_stream_data_uni = ?WINDOW_UNI
    },
    Conn = #conn_state{
        role = server,
        dcid = <<1, 2, 3, 4>>,
        local_params = Local,
        remote_params = #transport_params{},
        flow = #conn_flow{local_max_data = 1 bsl 20},
        loss_state = nquic_loss:init()
    },
    {ok, Stream0, _} = nquic_stream_manager:get_or_create(StreamID, #{}, server),
    Stream = nquic_flow:init_stream_limits(
        Stream0, Conn, nquic_stream_manager:type(StreamID)
    ),
    Conn#conn_state{streams_state = #conn_streams{streams = #{StreamID => Stream}}}.

header() ->
    #short_header{dcid = <<>>, packet_number = 0}.

max_stream_data_frames(#conn_state{flow = #conn_flow{pending_app_frames = Frames}}) ->
    [F || F <- Frames, is_record(F, max_stream_data)].
