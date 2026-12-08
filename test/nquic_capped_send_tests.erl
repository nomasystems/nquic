-module(nquic_capped_send_tests).

-include_lib("eunit/include/eunit.hrl").

-include("nquic_conn.hrl").
-include("nquic_frame.hrl").
-include("nquic_packet.hrl").

-define(SID, 0).
-define(LARGE, (1 bsl 20)).
-define(MANY_STREAMS, 64).

stream_window_caps_queued_test() ->
    State = state(#{stream_window => 4096}),
    {ok, Queued, State1} = capped(binary:copy(<<"a">>, 16384), nofin, State),
    ?assertEqual(4096, Queued),
    ?assertEqual(4096, (stream(State1))#stream_state.pending_send_size),
    ?assert(is_blocked(State1)),
    ?assertEqual([#stream_data_blocked{stream_id = ?SID, limit = 4096}], blocked_frames(State1)).

conn_window_caps_queued_test() ->
    State = state(#{conn_window => 4096}),
    {ok, Queued, State1} = capped(binary:copy(<<"a">>, 16384), nofin, State),
    ?assertEqual(4096, Queued),
    ?assert(is_blocked(State1)),
    ?assertEqual([#data_blocked{limit = 4096}], blocked_frames(State1)).

zero_queued_stream_window_sends_blocked_once_test() ->
    State = exhausted_stream_window(state(#{stream_window => 4096})),
    {ok, 0, State1} = capped(<<"abc">>, nofin, State),
    ?assert(is_blocked(State1)),
    ?assertEqual([#stream_data_blocked{stream_id = ?SID, limit = 4096}], blocked_frames(State1)),
    {ok, 0, State2} = capped(<<"abc">>, nofin, State1),
    ?assertEqual([#stream_data_blocked{stream_id = ?SID, limit = 4096}], blocked_frames(State2)).

zero_queued_conn_window_sends_blocked_once_test() ->
    State = exhausted_conn_window(state(#{conn_window => 4096})),
    {ok, 0, State1} = capped(<<"abc">>, nofin, State),
    ?assert(is_blocked(State1)),
    ?assertEqual([#data_blocked{limit = 4096}], blocked_frames(State1)),
    {ok, 0, State2} = capped(<<"abc">>, nofin, State1),
    ?assertEqual([#data_blocked{limit = 4096}], blocked_frames(State2)).

new_limit_sends_blocked_again_test() ->
    State = state(#{stream_window => 4096}),
    {ok, 4096, State1} = capped(binary:copy(<<"a">>, 8192), nofin, State),
    State2 = raise_stream_window(8192, State1),
    {ok, 4096, State3} = capped(binary:copy(<<"a">>, 8192), nofin, State2),
    ?assertEqual(
        [
            #stream_data_blocked{stream_id = ?SID, limit = 8192},
            #stream_data_blocked{stream_id = ?SID, limit = 4096}
        ],
        blocked_frames(State3)
    ).

fin_latched_only_with_last_octet_test() ->
    State = state(#{stream_window => 4096}),
    {ok, 4096, State1} = capped(binary:copy(<<"a">>, 6000), fin, State),
    ?assertNot((stream(State1))#stream_state.pending_send_fin),
    State2 = raise_stream_window(8192, State1),
    {ok, 1904, State3} = capped(binary:copy(<<"a">>, 1904), fin, State2),
    ?assert((stream(State3))#stream_state.pending_send_fin),
    ?assertNot(is_blocked(State3)).

empty_piece_with_fin_latches_fin_test() ->
    State = exhausted_stream_window(state(#{stream_window => 4096})),
    {ok, 0, State1} = capped(<<>>, fin, State),
    ?assert((stream(State1))#stream_state.pending_send_fin),
    ?assertNot(is_blocked(State1)),
    ?assertEqual([], blocked_frames(State1)).

empty_piece_without_fin_is_a_no_op_test() ->
    State = exhausted_stream_window(state(#{stream_window => 4096})),
    {ok, 0, State1} = capped(<<>>, nofin, State),
    ?assertNot(is_blocked(State1)),
    ?assertEqual([], blocked_frames(State1)),
    ?assertEqual(stream(State), stream(State1)).

buffer_limit_sends_no_blocked_frame_test() ->
    State = state(#{buffer => 1000}),
    {ok, 1000, State1} = capped(binary:copy(<<"a">>, 4000), nofin, State),
    ?assert(is_blocked(State1)),
    ?assertEqual([], blocked_frames(State1)),
    {ok, 0, State2} = capped(binary:copy(<<"a">>, 3000), nofin, State1),
    ?assert(is_blocked(State2)),
    ?assertEqual([], blocked_frames(State2)).

buffer_limited_stream_not_writable_while_buffer_full_test() ->
    State = state(#{buffer => 1000}),
    {ok, 1000, State1} = capped(binary:copy(<<"a">>, 4000), nofin, State),
    {ok, Events, State2} = max_data(2 * ?LARGE, State1),
    ?assertEqual([], Events),
    ?assert(is_blocked(State2)).

buffer_limited_stream_writable_after_drain_test() ->
    State = state(#{buffer => 1000}),
    {ok, 1000, State1} = capped(binary:copy(<<"a">>, 4000), nofin, State),
    State2 = nquic_protocol_streams_send:drain_pending_sends(State1, infinity),
    ?assertEqual(0, (stream(State2))#stream_state.pending_send_size),
    {ok, Events, State3} = max_data(2 * ?LARGE, State2),
    ?assertEqual([{stream_writable, ?SID}], Events),
    ?assertNot(is_blocked(State3)).

flow_blocked_stream_writable_on_credit_test() ->
    State = state(#{stream_window => 4096}),
    {ok, 4096, State1} = capped(binary:copy(<<"a">>, 8192), nofin, State),
    Header = #short_header{dcid = <<>>, packet_number = 0},
    Frame = #max_stream_data{stream_id = ?SID, max_stream_data = 8192},
    {ok, Events, State2} = nquic_protocol_recv:handle_frame(Frame, Header, State1),
    ?assertEqual([{stream_writable, ?SID}], Events),
    ?assertNot(is_blocked(State2)).

writable_events_follow_stream_order_test() ->
    Ids = [4 * N || N <- lists:seq(0, ?MANY_STREAMS - 1)],
    State = exhausted_conn_window(blocked_streams(Ids, state(#{conn_window => 4096}))),
    {ok, Events, _} = max_data(2 * ?LARGE, State),
    ?assertEqual([{stream_writable, Id} || Id <- Ids], Events).

fresh_stream_parked_at_zero_wakes_on_max_data_test() ->
    {SId, State} = fresh_stream(exhausted_conn_window(state(#{conn_window => 4096}))),
    {ok, 0, State1} = nquic_protocol:send_stream_capped(SId, <<"abc">>, nofin, State),
    {ok, Events, State2} = max_data(2 * ?LARGE, State1),
    ?assertEqual([{stream_writable, SId}], Events),
    ?assertMatch({ok, 3, _}, nquic_protocol:send_stream_capped(SId, <<"abc">>, nofin, State2)).

fresh_stream_refused_by_send_wakes_on_max_data_test() ->
    {SId, State} = fresh_stream(exhausted_conn_window(state(#{conn_window => 4096}))),
    {error, {conn_flow_control_blocked, 4096}, State1} =
        nquic_protocol:send_stream(SId, <<"abc">>, nofin, State),
    {ok, Events, _} = max_data(2 * ?LARGE, State1),
    ?assertEqual([{stream_writable, SId}], Events).

fresh_stream_refused_by_send_fin_wakes_on_max_data_test() ->
    {SId, State} = fresh_stream(exhausted_conn_window(state(#{conn_window => 4096}))),
    {error, {conn_flow_control_blocked, 4096}, State1} =
        nquic_protocol:send_stream(SId, <<"abc">>, fin, State),
    {ok, Events, _} = max_data(2 * ?LARGE, State1),
    ?assertEqual([{stream_writable, SId}], Events).

capped_refusal_before_peer_params_keeps_lazy_limits_test() ->
    {SId, State} = fresh_stream(state(#{})),
    {ok, 0, State1} = nquic_protocol:send_stream_capped(
        SId, <<"abc">>, nofin, State#conn_state{remote_params = undefined}
    ),
    State2 = State1#conn_state{remote_params = #transport_params{}},
    ?assertMatch({ok, 3, _}, nquic_protocol:send_stream_capped(SId, <<"abc">>, nofin, State2)).

send_refusal_before_peer_params_keeps_lazy_limits_test() ->
    {SId, State} = fresh_stream(state(#{})),
    {error, {stream_flow_control_blocked, 0}, State1} = nquic_protocol:send_stream(
        SId, <<"abc">>, nofin, State#conn_state{remote_params = undefined}
    ),
    State2 = State1#conn_state{remote_params = #transport_params{}},
    ?assertMatch({ok, _}, nquic_protocol:send_stream(SId, <<"abc">>, nofin, State2)).

%%%-----------------------------------------------------------------------------
%% HELPERS
%%%-----------------------------------------------------------------------------

fresh_stream(#conn_state{streams_state = SS} = State) ->
    State1 = State#conn_state{
        remote_params = #transport_params{},
        streams_state = SS#conn_streams{
            next_bidi_stream = 4, next_uni_stream = 2, peer_max_streams_bidi = 16
        }
    },
    {ok, SId, State2} = nquic_protocol:open_stream(#{type => bidi}, State1),
    {SId, State2}.

state(Opts) ->
    Stream = #stream_state{
        stream_id = ?SID,
        type = bidi,
        send_state = ready,
        send_max_data = maps:get(stream_window, Opts, ?LARGE),
        recv_window = ?LARGE
    },
    #conn_state{
        role = client,
        dcid = <<1, 2, 3, 4>>,
        flow = #conn_flow{remote_max_data = maps:get(conn_window, Opts, ?LARGE)},
        streams_state = #conn_streams{
            streams = #{?SID => Stream},
            send_buffer_high_water = maps:get(buffer, Opts, ?LARGE)
        },
        loss_state = nquic_loss:init()
    }.

capped(Data, Fin, State) ->
    nquic_protocol:send_stream_capped(?SID, Data, Fin, State).

stream(#conn_state{streams_state = #conn_streams{streams = Streams}}) ->
    maps:get(?SID, Streams).

is_blocked(#conn_state{streams_state = #conn_streams{blocked_streams = BS}}) ->
    maps:is_key(?SID, BS).

blocked_frames(#conn_state{flow = #conn_flow{pending_app_frames = Frames}}) ->
    [F || F <- Frames, is_record(F, stream_data_blocked) orelse is_record(F, data_blocked)].

exhausted_stream_window(#conn_state{streams_state = SS} = State) ->
    Stream = stream(State),
    Stream1 = Stream#stream_state{send_offset = Stream#stream_state.send_max_data},
    State#conn_state{
        streams_state = SS#conn_streams{streams = #{?SID => Stream1}}
    }.

exhausted_conn_window(#conn_state{flow = Flow} = State) ->
    State#conn_state{flow = Flow#conn_flow{data_sent = Flow#conn_flow.remote_max_data}}.

raise_stream_window(Limit, #conn_state{streams_state = SS} = State) ->
    Stream1 = (stream(State))#stream_state{send_max_data = Limit},
    State#conn_state{streams_state = SS#conn_streams{streams = #{?SID => Stream1}}}.

blocked_streams(Ids, #conn_state{streams_state = SS} = State) ->
    Base = stream(State),
    Streams = maps:from_list([{Id, Base#stream_state{stream_id = Id}} || Id <- Ids]),
    Blocked = maps:from_list([{Id, true} || Id <- Ids]),
    State#conn_state{
        streams_state = SS#conn_streams{streams = Streams, blocked_streams = Blocked}
    }.

max_data(Limit, State) ->
    Header = #short_header{dcid = <<>>, packet_number = 0},
    nquic_protocol_recv:handle_frame(#max_data{max_data = Limit}, Header, State).
