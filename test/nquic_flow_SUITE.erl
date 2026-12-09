%%%-------------------------------------------------------------------
%%% @doc Flow Control and Data Transfer Verification
%%% @end
%%%-------------------------------------------------------------------
-module(nquic_flow_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").
-include("nquic_conn.hrl").
-include("nquic_transport.hrl").
-compile([export_all, nowarn_export_all]).

all() ->
    [
        flow_control_test,
        unread_stream_stops_sender_test,
        read_resumes_sender_test,
        unread_streams_stop_at_conn_window_test,
        read_at_window_edge_releases_sender_test,
        reset_returns_credit_to_other_stream_test,
        stop_sending_returns_credit_test,
        fresh_stream_parked_at_zero_wakes_on_read_test,
        held_read_stops_sender_at_stream_window_test,
        consume_resumes_sender_test,
        held_stream_keeps_conn_credit_on_read_test,
        read_after_held_read_returns_own_credit_test,
        recv_rejects_invalid_option_test
    ].

end_per_suite(_Config) ->
    ok.

flow_control_test(_Config) ->
    LocalParams = #transport_params{
        initial_max_data = 1000,
        initial_max_stream_data_bidi_remote = 500,
        initial_max_stream_data_uni = 500
    },
    RemoteParams = #transport_params{
        initial_max_data = 1000,
        initial_max_stream_data_bidi_remote = 500,
        initial_max_stream_data_bidi_local = 500,
        initial_max_stream_data_uni = 500
    },

    ConnState0 = #conn_state{
        role = client,
        scid = <<1>>,
        dcid = <<2>>,
        local_params = LocalParams,
        remote_params = RemoteParams,
        streams_state = #conn_streams{streams = #{}}
    },

    ConnState = nquic_flow:init_conn_limits(ConnState0),

    {ok, StreamState0, _} = nquic_stream_manager:get_or_create(0, #{}, client),
    StreamState = nquic_flow:init_stream_limits(StreamState0, ConnState, bidi),

    ?assertEqual(ok, nquic_flow:check_conn_send(ConnState, 400)),
    ?assertEqual(ok, nquic_flow:check_stream_send(StreamState, 400)),

    ConnState1 = nquic_flow:on_stream_data_sent(ConnState, 0, 400),
    StreamState1 = StreamState#stream_state{send_offset = 400},

    ?assertEqual(ok, nquic_flow:check_conn_send(ConnState1, 200)),
    ?assertMatch({blocked, 500}, nquic_flow:check_stream_send(StreamState1, 200)),

    StreamState2 = StreamState1#stream_state{send_max_data = 1000},

    ?assertEqual(ok, nquic_flow:check_stream_send(StreamState2, 200)),

    ConnState2 = nquic_flow:on_stream_data_sent(ConnState1, 0, 200),
    _StreamState3 = StreamState2#stream_state{send_offset = 600},

    ?assertMatch({blocked, 1000}, nquic_flow:check_conn_send(ConnState2, 500)),

    Flow2 = ConnState2#conn_state.flow,
    ConnState3 = ConnState2#conn_state{flow = Flow2#conn_flow{remote_max_data = 2000}},

    ?assertEqual(ok, nquic_flow:check_conn_send(ConnState3, 500)),

    ok.

init_per_suite(Config) ->
    application:ensure_all_started(nquic),
    ok = nquic_test_util:ensure_test_certs(conf_dir()),
    Config.

-define(WINDOW, 16384).
-define(LARGE_WINDOW, 1048576).
-define(SETTLE_MS, 300).
-define(DEADLINE_MS, 5000).
-define(POLL_MS, 10).
-define(ON_CONSUME, #{stream_credit => on_consume}).
buffered(Drv, SId) ->
    case maps:find(SId, streams(Drv)) of
        {ok, #stream_state{app_buffer_size = Size}} -> Size;
        error -> 0
    end.

bytes_in_flight(Drv) ->
    {ok, #{bytes_in_flight := Bytes}} = nquic_ctx_driver:info(Drv),
    Bytes.

consume_resumes_sender_test(_Config) ->
    with_pair(#{initial_max_stream_data_bidi_remote => ?WINDOW}, fun(Client, Server) ->
        {ok, SId} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        ?assertEqual(?WINDOW, push(Client, SId, 8 * ?WINDOW)),
        {ok, SId} = nquic_ctx_driver:accept_stream(Server, ?DEADLINE_MS),
        ok = wait_until(fun() -> buffered(Server, SId) =:= ?WINDOW end),
        {ok, Data, nofin} = nquic_ctx_driver:read(Server, SId, ?ON_CONSUME),
        ?assertEqual(?WINDOW, byte_size(Data)),
        ok = nquic_ctx_driver:consume(Server, SId, ?WINDOW),
        ?assertEqual(?WINDOW, push(Client, SId, 8 * ?WINDOW)),
        ok = wait_until(fun() -> buffered(Server, SId) =:= ?WINDOW end),
        ?assertEqual(0, push(Client, SId, ?WINDOW))
    end).

conf_dir() ->
    filename:join(find_project_root(filename:dirname(code:which(?MODULE))), "test/conf").

establish(Port, Listener) ->
    Self = self(),
    Helper = spawn_link(fun() ->
        Result = nquic_ctx_driver:accept(Listener, #{timeout => ?DEADLINE_MS}),
        Self ! {server_drv, self(), Result},
        receive
            stop -> ok
        end
    end),
    ConnOpts = #{tls => #{alpn => [<<"h3">>], verify => verify_none}, timeout => ?DEADLINE_MS},
    {ok, Client} = nquic_ctx_driver:connect("127.0.0.1", Port, ConnOpts),
    receive
        {server_drv, Helper, {ok, Server}} -> {Client, Server, Helper}
    after ?DEADLINE_MS ->
        ct:fail(accept_timeout)
    end.

find_project_root(Dir) ->
    case filelib:is_file(filename:join(Dir, "rebar.config")) of
        true -> Dir;
        false -> find_project_root(filename:dirname(Dir))
    end.

held_read_stops_sender_at_stream_window_test(_Config) ->
    with_pair(#{initial_max_stream_data_bidi_remote => ?WINDOW}, fun(Client, Server) ->
        {ok, SId} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        ?assertEqual(?WINDOW, push(Client, SId, 8 * ?WINDOW)),
        {ok, SId} = nquic_ctx_driver:accept_stream(Server, ?DEADLINE_MS),
        ok = wait_until(fun() -> buffered(Server, SId) =:= ?WINDOW end),
        {ok, Data, nofin} = nquic_ctx_driver:read(Server, SId, ?ON_CONSUME),
        ?assertEqual(?WINDOW, byte_size(Data)),
        ?assertEqual(0, push(Client, SId, ?WINDOW)),
        ?assertEqual(0, buffered(Server, SId))
    end).

held_stream_keeps_conn_credit_on_read_test(_Config) ->
    Transport = #{
        initial_max_data => ?WINDOW + ?WINDOW div 2, initial_max_stream_data_bidi_remote => ?WINDOW
    },
    with_pair(Transport, fun(Client, Server) ->
        {ok, A} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        ?assertEqual(?WINDOW, push(Client, A, 2 * ?WINDOW)),
        {ok, A} = nquic_ctx_driver:accept_stream(Server, ?DEADLINE_MS),
        ok = wait_until(fun() -> buffered(Server, A) =:= ?WINDOW end),
        {ok, Data, nofin} = nquic_ctx_driver:read(Server, A, ?ON_CONSUME),
        ?assertEqual(?WINDOW, byte_size(Data)),
        B = open_bidi(Client),
        ?assertEqual(?WINDOW, push(Client, B, 2 * ?WINDOW)),
        ?assertEqual(0, push(Client, A, ?WINDOW))
    end).

fresh_stream_parked_at_zero_wakes_on_read_test(_Config) ->
    Transport = #{
        initial_max_data => ?WINDOW, initial_max_stream_data_bidi_remote => ?LARGE_WINDOW
    },
    with_pair(Transport, fun(Client, Server) ->
        {ok, A} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        {ok, ?WINDOW} = nquic_ctx_driver:send_capped(Client, A, payload(?WINDOW), nofin),
        ok = wait_until(fun() -> buffered(Server, A) =:= ?WINDOW end),
        B = open_bidi(Client),
        ?assertEqual({ok, 0}, nquic_ctx_driver:send_capped(Client, B, payload(1000), nofin)),
        {ok, Data, nofin} = nquic_ctx_driver:recv(Server, A, ?DEADLINE_MS),
        ?assertEqual(?WINDOW, byte_size(Data)),
        ok = nquic_ctx_driver:await_writable(Client, B, ?DEADLINE_MS),
        ?assertEqual({ok, 1000}, nquic_ctx_driver:send_capped(Client, B, payload(1000), nofin))
    end).

open_bidi(Drv) ->
    {ok, SId} = nquic_ctx_driver:open_stream(Drv, #{type => bidi}),
    SId.

payload(Size) ->
    binary:copy(<<"a">>, Size).

push(Drv, SId, Total) ->
    {ok, Queued} = nquic_ctx_driver:send_capped(Drv, SId, payload(Total), nofin),
    push(Drv, SId, Total - Queued, Queued).

push(_Drv, _SId, 0, Sent) ->
    Sent;
push(Drv, SId, Left, Sent) ->
    case nquic_ctx_driver:await_writable(Drv, SId, ?SETTLE_MS) of
        ok ->
            {ok, Queued} = nquic_ctx_driver:send_capped(Drv, SId, payload(Left), nofin),
            push(Drv, SId, Left - Queued, Sent + Queued);
        {error, timeout} ->
            Sent
    end.

read_at_window_edge_releases_sender_test(_Config) ->
    Transport = #{
        initial_max_data => ?WINDOW, initial_max_stream_data_bidi_remote => ?LARGE_WINDOW
    },
    with_pair(Transport, fun(Client, Server) ->
        {ok, SId} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        {ok, ?WINDOW} = nquic_ctx_driver:send_capped(Client, SId, payload(2 * ?WINDOW), nofin),
        ok = wait_until(fun() -> buffered(Server, SId) =:= ?WINDOW end),
        ok = wait_until(fun() -> bytes_in_flight(Client) =:= 0 end),
        ?assertEqual({error, timeout}, nquic_ctx_driver:await_writable(Client, SId, ?SETTLE_MS)),
        {ok, Data, nofin} = nquic_ctx_driver:recv(Server, SId, ?DEADLINE_MS),
        ?assertEqual(?WINDOW, byte_size(Data)),
        ok = nquic_ctx_driver:await_writable(Client, SId, ?DEADLINE_MS),
        ?assertEqual(
            {ok, ?WINDOW}, nquic_ctx_driver:send_capped(Client, SId, payload(?WINDOW), nofin)
        )
    end).

read_after_held_read_returns_own_credit_test(_Config) ->
    Half = ?WINDOW div 2,
    with_pair(#{initial_max_stream_data_bidi_remote => ?WINDOW}, fun(Client, Server) ->
        {ok, SId} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        ?assertEqual(Half, push(Client, SId, Half)),
        {ok, SId} = nquic_ctx_driver:accept_stream(Server, ?DEADLINE_MS),
        ok = wait_until(fun() -> buffered(Server, SId) =:= Half end),
        {ok, Held, nofin} = nquic_ctx_driver:read(Server, SId, ?ON_CONSUME),
        ?assertEqual(Half, byte_size(Held)),
        ?assertEqual(Half, push(Client, SId, ?WINDOW)),
        ok = wait_until(fun() -> buffered(Server, SId) =:= Half end),
        {ok, Read, nofin} = nquic_ctx_driver:recv(Server, SId, ?DEADLINE_MS),
        ?assertEqual(Half, byte_size(Read)),
        ?assertEqual(0, push(Client, SId, ?WINDOW)),
        ?assertEqual(
            {error, {exceeds_held, Half}}, nquic_ctx_driver:consume(Server, SId, Half + 1)
        ),
        ok = nquic_ctx_driver:consume(Server, SId, Half),
        ?assertEqual(?WINDOW, push(Client, SId, 2 * ?WINDOW))
    end).

read_resumes_sender_test(_Config) ->
    with_pair(#{initial_max_stream_data_bidi_remote => ?WINDOW}, fun(Client, Server) ->
        {ok, SId} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        ?assertEqual(?WINDOW, push(Client, SId, 8 * ?WINDOW)),
        {ok, SId} = nquic_ctx_driver:accept_stream(Server, ?DEADLINE_MS),
        ok = wait_until(fun() -> buffered(Server, SId) =:= ?WINDOW end),
        {ok, Data, nofin} = nquic_ctx_driver:recv(Server, SId, ?DEADLINE_MS),
        ?assertEqual(?WINDOW, byte_size(Data)),
        ?assertEqual(?WINDOW, push(Client, SId, 8 * ?WINDOW)),
        ok = wait_until(fun() -> buffered(Server, SId) =:= ?WINDOW end),
        ?assertEqual(0, push(Client, SId, ?WINDOW)),
        ?assertEqual(?WINDOW, buffered(Server, SId))
    end).

recv_rejects_invalid_option_test(_Config) ->
    with_pair(#{}, fun(Client, Server) ->
        {ok, SId} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        ok = nquic_ctx_driver:send(Client, SId, payload(10)),
        {ok, SId} = nquic_ctx_driver:accept_stream(Server, ?DEADLINE_MS),
        ?assertEqual(
            {error, {opts, {invalid_option, stream_credit}}},
            nquic_ctx_driver:read(Server, SId, #{stream_credit => later})
        ),
        ?assertEqual(
            {error, {opts, {invalid_option, credit}}},
            nquic_ctx_driver:read(Server, SId, #{credit => on_read})
        ),
        ?assertEqual(10, buffered(Server, SId))
    end).

reset_returns_credit_to_other_stream_test(_Config) ->
    Transport = #{
        initial_max_data => ?WINDOW, initial_max_stream_data_bidi_remote => ?LARGE_WINDOW
    },
    with_pair(Transport, fun(Client, Server) ->
        {ok, A} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        {ok, ?WINDOW} = nquic_ctx_driver:send_capped(Client, A, payload(?WINDOW), nofin),
        ok = wait_until(fun() -> buffered(Server, A) =:= ?WINDOW end),
        B = open_bidi(Client),
        ?assertEqual(0, push(Client, B, 1000)),
        ok = nquic_ctx_driver:reset_stream(Client, A, 1),
        ok = nquic_ctx_driver:await_writable(Client, B, ?DEADLINE_MS),
        ?assertEqual({ok, 1000}, nquic_ctx_driver:send_capped(Client, B, payload(1000), nofin))
    end).

send_state(Drv, SId) ->
    case maps:find(SId, streams(Drv)) of
        {ok, #stream_state{send_state = State}} -> State;
        error -> closed
    end.

start_listener(Transport) ->
    ConfDir = conf_dir(),
    {ok, Listener} = nquic:listen(0, #{
        transport => Transport,
        tls => #{
            certfile => filename:join(ConfDir, "server.pem"),
            keyfile => filename:join(ConfDir, "server.key"),
            alpn => [<<"h3">>]
        }
    }),
    {ok, Port} = nquic:get_port(Listener),
    {Listener, Port}.

stop_sending_returns_credit_test(_Config) ->
    Transport = #{
        initial_max_data => ?WINDOW, initial_max_stream_data_bidi_remote => ?LARGE_WINDOW
    },
    with_pair(Transport, fun(Client, Server) ->
        {ok, A} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        {ok, ?WINDOW} = nquic_ctx_driver:send_capped(Client, A, payload(?WINDOW), nofin),
        {ok, A} = nquic_ctx_driver:accept_stream(Server, ?DEADLINE_MS),
        ok = wait_until(fun() -> buffered(Server, A) =:= ?WINDOW end),
        B = open_bidi(Client),
        ?assertEqual(0, push(Client, B, 1000)),
        ok = nquic_ctx_driver:stop_sending(Server, A, 42),
        ?assertEqual(0, buffered(Server, A)),
        ok = wait_until(fun() -> send_state(Client, A) =/= send end),
        ok = nquic_ctx_driver:await_writable(Client, B, ?DEADLINE_MS),
        ?assertEqual({ok, 1000}, nquic_ctx_driver:send_capped(Client, B, payload(1000), nofin))
    end).

streams(Drv) ->
    {ok, #conn_state{streams_state = #conn_streams{streams = Streams}}} =
        nquic_ctx_driver:conn_state(Drv),
    Streams.

total_buffered(Drv) ->
    maps:fold(
        fun(_, #stream_state{app_buffer_size = Size}, Acc) -> Acc + Size end, 0, streams(Drv)
    ).

unread_stream_stops_sender_test(_Config) ->
    with_pair(#{initial_max_stream_data_bidi_remote => ?WINDOW}, fun(Client, Server) ->
        {ok, SId} = nquic_ctx_driver:open_stream(Client, #{type => bidi}),
        ?assertEqual(?WINDOW, push(Client, SId, 8 * ?WINDOW)),
        {ok, SId} = nquic_ctx_driver:accept_stream(Server, ?DEADLINE_MS),
        ok = wait_until(fun() -> buffered(Server, SId) =:= ?WINDOW end),
        ?assertEqual(0, push(Client, SId, ?WINDOW)),
        ?assertEqual(?WINDOW, buffered(Server, SId))
    end).

unread_streams_stop_at_conn_window_test(_Config) ->
    Transport = #{initial_max_data => 2 * ?WINDOW, initial_max_stream_data_bidi_remote => ?WINDOW},
    with_pair(Transport, fun(Client, Server) ->
        Streams = [open_bidi(Client) || _ <- lists:seq(1, 4)],
        Sent = lists:sum([push(Client, SId, ?WINDOW) || SId <- Streams]),
        ?assertEqual(2 * ?WINDOW, Sent),
        ok = wait_until(fun() -> total_buffered(Server) =:= 2 * ?WINDOW end),
        ?assertEqual(0, lists:sum([push(Client, SId, ?WINDOW) || SId <- Streams])),
        ?assertEqual(2 * ?WINDOW, total_buffered(Server))
    end).

wait_until(Pred) ->
    wait_until(Pred, erlang:monotonic_time(millisecond) + ?DEADLINE_MS).

wait_until(Pred, Deadline) ->
    case Pred() of
        true ->
            ok;
        false ->
            case erlang:monotonic_time(millisecond) > Deadline of
                true ->
                    {error, deadline};
                false ->
                    receive
                    after ?POLL_MS -> wait_until(Pred, Deadline)
                    end
            end
    end.

with_pair(Transport, Fun) ->
    {Listener, Port} = start_listener(Transport),
    {Client, Server, Helper} = establish(Port, Listener),
    Fun(Client, Server),
    ok = nquic_ctx_driver:close(Client),
    ok = nquic_ctx_driver:close(Server),
    Helper ! stop,
    ok = nquic:stop_listener(Listener).
