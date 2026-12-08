-module(nquic_send_round_robin_tests).

-include_lib("eunit/include/eunit.hrl").
-include("nquic_conn.hrl").
-include("nquic_frame.hrl").

-export([buffered_streams/2, drain_round/2]).

-define(BACKLOG, (64 * 1024)).
-define(STREAMS, 64).
-define(ROUNDS, 40).
-define(ODD_OCTETS, 500).

small_flushes_reach_every_stream_test() ->
    State0 = buffered_streams(?STREAMS, ?BACKLOG),
    PB = nquic_protocol_send:packet_payload_budget(State0),
    Limit = 3 * PB + ?ODD_OCTETS,
    {Drained, _} = rounds(lists:duplicate(?ROUNDS, Limit), State0),
    Octets = [maps:get(Id, Drained, 0) || Id <- stream_ids(?STREAMS)],
    ?assertEqual([], [Id || {Id, 0} <- lists:zip(stream_ids(?STREAMS), Octets)]),
    ?assert(lists:max(Octets) - lists:min(Octets) =< 2 * PB).

each_flush_starts_after_the_last_stream_served_test() ->
    State0 = buffered_streams(3, ?BACKLOG),
    PB = nquic_protocol_send:packet_payload_budget(State0),
    Served = served_per_round(lists:duplicate(6, PB), State0),
    ?assertEqual([[0], [4], [8], [0], [4], [8]], Served).

budget_below_one_frame_keeps_the_turn_test() ->
    State0 = buffered_streams(2, ?BACKLOG),
    PB = nquic_protocol_send:packet_payload_budget(State0),
    Small = PB div 4,
    Served = served_per_round(lists:duplicate(8, Small), State0),
    ?assertEqual([[0], [0], [0], [0], [4], [4], [4], [4]], Served).

budget_below_the_frame_header_keeps_the_turn_test() ->
    State0 = buffered_streams_with([0, 64], ?BACKLOG),
    PB = nquic_protocol_send:packet_payload_budget(State0),
    {[[0], [64]], State1} = lists:mapfoldl(fun served/2, State0, [PB, PB div 2]),
    Header = header_octets(64, State1),
    ?assert(header_octets(0, State1) < Header),
    {Served, _} = lists:mapfoldl(fun served/2, State1, [Header, PB]),
    ?assertEqual([[], [0, 64]], Served).

served_per_round(Limits, State0) ->
    {Served, _} = lists:mapfoldl(fun served/2, State0, Limits),
    Served.

served(Limit, State) ->
    {Frames, State1} = drain_round(Limit, State),
    {lists:usort([Id || #stream{stream_id = Id} <- Frames]), State1}.

header_octets(Id, #conn_state{streams_state = #conn_streams{streams = Streams}}) ->
    #stream_state{send_offset = Off, pending_send_size = Size} = maps:get(Id, Streams),
    nquic_protocol_streams_send:stream_frame_overhead(Id, Off - Size).

rounds(Limits, State0) ->
    lists:foldl(
        fun(Limit, {Acc, S}) ->
            {Frames, S1} = drain_round(Limit, S),
            Acc1 = lists:foldl(
                fun(#stream{stream_id = Id, length = Len}, A) ->
                    maps:update_with(Id, fun(V) -> V + Len end, Len, A)
                end,
                Acc,
                Frames
            ),
            {Acc1, S1}
        end,
        {#{}, State0},
        Limits
    ).

-doc "Drain once with `Limit`, then empty the send queue as a flush would.".
drain_round(Limit, State) ->
    State1 = nquic_protocol_streams_send:drain_pending_sends(State, Limit),
    Flow = State1#conn_state.flow,
    Frames = [F || {_, _, F} <- Flow#conn_flow.pending_app_pre_encoded],
    Empty = Flow#conn_flow{
        pending_app_pre_encoded = [], pending_app_frames = [], queued_app_send_bytes = 0
    },
    {Frames, State1#conn_state{flow = Empty}}.

stream_ids(N) ->
    [4 * I || I <- lists:seq(0, N - 1)].

-doc "`N` client bidi streams, each with `Backlog` octets queued.".
buffered_streams(N, Backlog) ->
    buffered_streams_with(stream_ids(N), Backlog).

buffered_streams_with(Ids, Backlog) ->
    Data = binary:copy(<<"a">>, Backlog),
    Streams = maps:from_list([
        {Id, (nquic_stream_statem:new(Id, bidi))#stream_state{
            send_state = send,
            send_offset = Backlog,
            send_max_data = 16#FFFFFFFF,
            pending_send_data = [Data],
            pending_send_size = Backlog
        }}
     || Id <- Ids
    ]),
    #conn_state{
        role = client,
        scid = <<0:64>>,
        dcid = <<1:64>>,
        streams_state = #conn_streams{
            streams = Streams,
            pending_send_streams = maps:map(fun(_, _) -> true end, Streams),
            next_bidi_stream = lists:max(Ids) + 4,
            next_uni_stream = 2
        },
        flow = #conn_flow{remote_max_data = 16#FFFFFFFF},
        pn_spaces = #{application => #{next_pn => 0}},
        loss_state = nquic_loss:init()
    }.
