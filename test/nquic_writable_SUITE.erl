%%%-------------------------------------------------------------------
%%% @doc Writable-edge / send-backpressure integration tests.
%%%
%%% Drives the production library path through the test owner-loop
%%% `m:nquic_ctx_driver'. The driver's `send/4' / `send_fin/4' are the
%%% owner-loop equivalent of the old pid `send_sync': they retry
%%% `nquic_lib:send' across the peer's flow-control window, splitting
%%% the payload and pumping recv for credit, and surface
%%% `{error, {timeout, send}}' when the window never reopens within the
%%% deadline. The constrained windows come from the listener's
%%% `transport_params' (a real ctx-model concept); the pid-only
%%% `send_buffer' / `send_timeout' transport opts are gone; the
%%% per-call deadline is now the driver send argument.
%%% @end
%%%-------------------------------------------------------------------
-module(nquic_writable_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").
-include("nquic_transport.hrl").
-compile([export_all, nowarn_export_all]).

all() ->
    [
        is_writable_api_test,
        send_sync_blocks_until_buffer_drains_test,
        send_sync_times_out_when_buffer_stays_full_test,
        send4_one_mib_over_constrained_window_completes_test,
        send4_per_call_timeout_overrides_send_timeout_test,
        send4_completes_when_slow_reader_resumes_test,
        send_capped_stream_window_test,
        send_capped_conn_window_test,
        send_capped_fin_waits_for_last_octet_test,
        send_capped_zero_queued_waits_for_credit_test,
        send_capped_send_buffer_test
    ].

init_per_suite(Config) ->
    ssl:start(),
    application:ensure_all_started(crypto),
    ok = nquic_test_util:ensure_test_certs(conf_dir()),
    Config.

end_per_suite(_Config) ->
    ssl:stop(),
    ok.

is_writable_api_test(_Config) ->
    {ok, Listener} = listen(#{}),
    {ok, Port} = nquic:get_port(Listener),
    {ClientDrv, ServerDrv, Helper} = establish(Port, Listener),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    ?assert(nquic_ctx_driver:is_writable(ClientDrv, SId)),

    ?assertNot(nquic_ctx_driver:is_writable(ClientDrv, 999)),

    ok = nquic_ctx_driver:close_stream(ClientDrv, SId),
    timer:sleep(50),
    ?assertNot(nquic_ctx_driver:is_writable(ClientDrv, SId)),

    teardown(ClientDrv, ServerDrv, Helper),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

%%%-------------------------------------------------------------------
%%% Blocking send / send_fin (backpressure semantics)
%%%-------------------------------------------------------------------

send_sync_blocks_until_buffer_drains_test(_Config) ->
    {ok, Listener} = listen(#{}),
    {ok, Port} = nquic:get_port(Listener),
    {ClientDrv, ServerDrv, Helper} = establish(Port, Listener),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    Payload = binary:copy(<<"q">>, 256 * 1024),

    TestPid = self(),
    SenderRef = make_ref(),
    spawn(fun() ->
        Result = nquic_ctx_driver:send_fin(ClientDrv, SId, Payload),
        TestPid ! {sender_done, SenderRef, Result}
    end),

    {ok, SId} = nquic_ctx_driver:accept_stream(ServerDrv, 5000),
    {ok, Received} = recv_all(ServerDrv, SId, byte_size(Payload), 10000),
    ?assertEqual(Payload, Received),

    receive
        {sender_done, SenderRef, ok} -> ok;
        {sender_done, SenderRef, Other} -> ct:fail({unexpected_send_result, Other})
    after 5000 -> ct:fail(send_did_not_complete)
    end,

    teardown(ClientDrv, ServerDrv, Helper),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

send_sync_times_out_when_buffer_stays_full_test(_Config) ->
    TP = #transport_params{
        initial_max_data = 256,
        initial_max_stream_data_bidi_local = 256,
        initial_max_stream_data_bidi_remote = 64,
        initial_max_stream_data_uni = 256,
        initial_max_streams_bidi = 16,
        initial_max_streams_uni = 16
    },
    {ok, Listener} = listen(#{transport_params => TP}),
    {ok, Port} = nquic:get_port(Listener),
    ClientDrv = establish_unresponsive_peer(Port, Listener),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    Payload = binary:copy(<<"x">>, 8 * 1024),

    %% Peer is unresponsive: no MAX_STREAM_DATA / MAX_DATA credit is
    %% ever granted, so the send cannot complete and the deadline fires.
    Result = nquic_ctx_driver:send(ClientDrv, SId, Payload, 200),
    ?assertEqual({error, {timeout, send}}, Result),

    try_ignore(fun() -> nquic_ctx_driver:close(ClientDrv) end),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

send4_one_mib_over_constrained_window_completes_test(_Config) ->
    TP = #transport_params{
        initial_max_data = 65536,
        initial_max_stream_data_bidi_local = 65536,
        initial_max_stream_data_bidi_remote = 32768,
        initial_max_stream_data_uni = 65536,
        initial_max_streams_bidi = 16,
        initial_max_streams_uni = 16
    },
    {ok, Listener} = listen(#{transport_params => TP}),
    {ok, Port} = nquic:get_port(Listener),
    {ClientDrv, ServerDrv, Helper} = establish(Port, Listener),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    Payload = binary:copy(<<"z">>, 1024 * 1024),

    TestPid = self(),
    SenderRef = make_ref(),
    spawn(fun() ->
        Result = nquic_ctx_driver:send_fin(ClientDrv, SId, Payload, 30000),
        TestPid ! {sender_done, SenderRef, Result}
    end),

    {ok, SId} = nquic_ctx_driver:accept_stream(ServerDrv, 5000),
    {ok, Received} = recv_all(ServerDrv, SId, byte_size(Payload), 30000),
    ?assertEqual(Payload, Received),

    receive
        {sender_done, SenderRef, ok} -> ok;
        {sender_done, SenderRef, Other} -> ct:fail({unexpected_send_result, Other})
    after 30000 -> ct:fail(send_did_not_complete)
    end,

    teardown(ClientDrv, ServerDrv, Helper),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

send4_per_call_timeout_overrides_send_timeout_test(_Config) ->
    TP = #transport_params{
        initial_max_data = 256,
        initial_max_stream_data_bidi_local = 256,
        initial_max_stream_data_bidi_remote = 64,
        initial_max_stream_data_uni = 256,
        initial_max_streams_bidi = 16,
        initial_max_streams_uni = 16
    },
    {ok, Listener} = listen(#{transport_params => TP}),
    {ok, Port} = nquic:get_port(Listener),
    ClientDrv = establish_unresponsive_peer(Port, Listener),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    Payload = binary:copy(<<"x">>, 8 * 1024),

    Start = erlang:monotonic_time(millisecond),
    Result = nquic_ctx_driver:send(ClientDrv, SId, Payload, 200),
    Elapsed = erlang:monotonic_time(millisecond) - Start,

    ?assertEqual({error, {timeout, send}}, Result),
    ?assert(Elapsed >= 200),
    ?assert(Elapsed < 5000),

    try_ignore(fun() -> nquic_ctx_driver:close(ClientDrv) end),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

send4_completes_when_slow_reader_resumes_test(_Config) ->
    TP = #transport_params{
        initial_max_data = 65536,
        initial_max_stream_data_bidi_local = 65536,
        initial_max_stream_data_bidi_remote = 32768,
        initial_max_stream_data_uni = 65536,
        initial_max_streams_bidi = 16,
        initial_max_streams_uni = 16
    },
    {ok, Listener} = listen(#{transport_params => TP}),
    {ok, Port} = nquic:get_port(Listener),
    {ClientDrv, ServerDrv, Helper} = establish(Port, Listener),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    Payload = binary:copy(<<"s">>, 256 * 1024),

    TestPid = self(),
    SenderRef = make_ref(),
    spawn(fun() ->
        Result = nquic_ctx_driver:send_fin(ClientDrv, SId, Payload, 30000),
        TestPid ! {sender_done, SenderRef, Result}
    end),

    {ok, SId} = nquic_ctx_driver:accept_stream(ServerDrv, 5000),
    timer:sleep(750),
    {ok, Received} = recv_all(ServerDrv, SId, byte_size(Payload), 30000),
    ?assertEqual(Payload, Received),

    receive
        {sender_done, SenderRef, ok} -> ok;
        {sender_done, SenderRef, Other} -> ct:fail({unexpected_send_result, Other})
    after 30000 -> ct:fail(send_did_not_complete)
    end,

    teardown(ClientDrv, ServerDrv, Helper),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

%%%-------------------------------------------------------------------
%%% Capped send
%%%-------------------------------------------------------------------

send_capped_stream_window_test(_Config) ->
    capped_window_case(small_window_params(1048576, 4096), nofin).

send_capped_conn_window_test(_Config) ->
    capped_window_case(small_window_params(4096, 1048576), nofin).

send_capped_fin_waits_for_last_octet_test(_Config) ->
    capped_window_case(small_window_params(1048576, 4096), fin).

send_capped_zero_queued_waits_for_credit_test(_Config) ->
    {ok, Listener} = listen(#{transport_params => small_window_params(1048576, 4096)}),
    {ok, Port} = nquic:get_port(Listener),
    ClientDrv = establish_unresponsive_peer(Port, Listener),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    ?assertEqual({ok, 4096}, nquic_ctx_driver:send_capped(ClientDrv, SId, payload(5000), nofin)),
    ?assertEqual({ok, 0}, nquic_ctx_driver:send_capped(ClientDrv, SId, payload(100), nofin)),
    ?assertEqual({error, timeout}, nquic_ctx_driver:await_writable(ClientDrv, SId, 200)),

    try_ignore(fun() -> nquic_ctx_driver:close(ClientDrv) end),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

send_capped_send_buffer_test(_Config) ->
    {ok, Listener} = listen(#{}),
    {ok, Port} = nquic:get_port(Listener),
    {ClientDrv, ServerDrv, Helper} = establish(Port, Listener, #{
        transport => #{send_buffer => 4096}
    }),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    Payload = payload(65536),
    ?assertEqual({ok, 4096}, nquic_ctx_driver:send_capped_noflush(ClientDrv, SId, Payload, fin)),
    <<_:4096/binary, Rest/binary>> = Payload,
    ?assertEqual({ok, 0}, nquic_ctx_driver:send_capped_noflush(ClientDrv, SId, Rest, fin)),
    ok = nquic_ctx_driver:flush(ClientDrv),
    ok = nquic_ctx_driver:await_writable(ClientDrv, SId, 5000),
    Sender = spawn_capped_sender(ClientDrv, SId, Rest, fin),

    {ok, SId} = nquic_ctx_driver:accept_stream(ServerDrv, 5000),
    ?assertEqual({ok, Payload, fin}, recv_to_fin(ServerDrv, SId, 10000)),
    {ok, _} = await_sender(Sender),

    teardown(ClientDrv, ServerDrv, Helper),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

capped_window_case(TP, Fin) ->
    {ok, Listener} = listen(#{transport_params => TP}),
    {ok, Port} = nquic:get_port(Listener),
    {ClientDrv, ServerDrv, Helper} = establish(Port, Listener),

    {ok, SId} = nquic_ctx_driver:open_stream(ClientDrv, #{type => bidi}),
    Payload = payload(16384),
    Sender = spawn_capped_sender(ClientDrv, SId, Payload, Fin),

    {ok, SId} = nquic_ctx_driver:accept_stream(ServerDrv, 5000),
    case Fin of
        fin ->
            ?assertEqual({ok, Payload, fin}, recv_to_fin(ServerDrv, SId, 10000));
        nofin ->
            ?assertEqual({ok, Payload}, recv_all(ServerDrv, SId, byte_size(Payload), 10000))
    end,
    {ok, [First | _]} = await_sender(Sender),
    ?assertEqual(4096, First),

    teardown(ClientDrv, ServerDrv, Helper),
    try_ignore(fun() -> gen_server:stop(Listener) end),
    ok.

small_window_params(ConnWindow, StreamWindow) ->
    #transport_params{
        initial_max_data = ConnWindow,
        initial_max_stream_data_bidi_local = StreamWindow,
        initial_max_stream_data_bidi_remote = StreamWindow,
        initial_max_stream_data_uni = StreamWindow,
        initial_max_streams_bidi = 16,
        initial_max_streams_uni = 16
    }.

payload(Size) ->
    <<<<(N rem 251)>> || N <- lists:seq(0, Size - 1)>>.

spawn_capped_sender(Drv, SId, Bin, Fin) ->
    Self = self(),
    Ref = make_ref(),
    spawn_link(fun() -> Self ! {capped_sent, Ref, capped_send_all(Drv, SId, Bin, Fin, [])} end),
    Ref.

await_sender(Ref) ->
    receive
        {capped_sent, Ref, Result} -> Result
    after 10000 -> ct:fail(capped_send_did_not_complete)
    end.

capped_send_all(Drv, SId, Bin, Fin, Acc) ->
    case nquic_ctx_driver:send_capped(Drv, SId, Bin, Fin) of
        {ok, Queued} when Queued =:= byte_size(Bin) ->
            {ok, lists:reverse([Queued | Acc])};
        {ok, Queued} ->
            <<_:Queued/binary, Tail/binary>> = Bin,
            case nquic_ctx_driver:await_writable(Drv, SId, 5000) of
                ok -> capped_send_all(Drv, SId, Tail, Fin, [Queued | Acc]);
                {error, _} = Err -> Err
            end;
        {error, _} = Err ->
            Err
    end.

recv_to_fin(Drv, SId, Timeout) ->
    recv_to_fin(Drv, SId, Timeout, <<>>).

recv_to_fin(Drv, SId, Timeout, Acc) ->
    case nquic_ctx_driver:recv(Drv, SId, Timeout) of
        {ok, Bin, nofin} -> recv_to_fin(Drv, SId, Timeout, <<Acc/binary, Bin/binary>>);
        {ok, Bin, fin} -> {ok, <<Acc/binary, Bin/binary>>, fin};
        {error, _} = Err -> Err
    end.

%%%-----------------------------------------------------------------------------
%% HELPERS
%%%-----------------------------------------------------------------------------

listen(Extra) ->
    ConfDir = conf_dir(),
    Base = #{
        tls => #{
            certfile => filename:join(ConfDir, "server.pem"),
            keyfile => filename:join(ConfDir, "server.key"),
            alpn => [<<"h3">>]
        }
    },
    nquic:listen(0, maps:merge(Base, Extra)).

establish(Port, Listener) ->
    establish(Port, Listener, #{}).

establish(Port, Listener, ExtraConnOpts) ->
    Self = self(),
    Helper = spawn_link(fun() ->
        Result = nquic_ctx_driver:accept(Listener, #{timeout => 5000}),
        Self ! {server_drv, self(), Result},
        receive
            stop -> ok
        end
    end),
    ConnOpts = maps:merge(
        #{tls => #{alpn => [<<"h3">>], verify => verify_none}, timeout => 5000}, ExtraConnOpts
    ),
    {ok, ClientDrv} = nquic_ctx_driver:connect("127.0.0.1", Port, ConnOpts),
    ServerDrv =
        receive
            {server_drv, Helper, {ok, SD}} -> SD;
            {server_drv, Helper, {error, E}} -> ct:fail({accept_failed, E})
        after 10000 ->
            ct:fail(accept_timeout)
        end,
    {ClientDrv, ServerDrv, Helper}.

teardown(ClientDrv, ServerDrv, Helper) ->
    try_ignore(fun() -> nquic_ctx_driver:close(ClientDrv) end),
    try_ignore(fun() -> nquic_ctx_driver:close(ServerDrv) end),
    Helper ! stop,
    ok.

%% Hand back a client whose peer completed the handshake and then went
%% unresponsive (owner killed post-accept, conn_state already exported
%% so nothing services the connection server-side). No flow-control
%% credit is ever granted: the ctx-model equivalent of the old pid
%% send-buffer / send_timeout backpressure that timed a send out.
establish_unresponsive_peer(Port, Listener) ->
    Self = self(),
    _ = spawn(fun() ->
        case nquic_ctx_driver:accept(Listener, #{timeout => 5000}) of
            {ok, SD} ->
                Self ! {peer_ready, ok},
                exit(SD, kill);
            {error, E} ->
                Self ! {peer_ready, {error, E}}
        end
    end),
    ConnOpts = #{tls => #{alpn => [<<"h3">>], verify => verify_none}, timeout => 5000},
    {ok, ClientDrv} = nquic_ctx_driver:connect("127.0.0.1", Port, ConnOpts),
    receive
        {peer_ready, ok} -> ok;
        {peer_ready, {error, E2}} -> ct:fail({accept_failed, E2})
    after 10000 ->
        ct:fail(accept_timeout)
    end,
    ClientDrv.

-spec recv_all(nquic_ctx_driver:driver(), nquic:stream_id(), non_neg_integer(), timeout()) ->
    {ok, binary()} | {error, term()}.
recv_all(Drv, SId, Total, Timeout) ->
    recv_all(Drv, SId, Total, Timeout, <<>>).

-spec recv_all(
    nquic_ctx_driver:driver(), nquic:stream_id(), non_neg_integer(), timeout(), binary()
) ->
    {ok, binary()} | {error, term()}.
recv_all(_Drv, _SId, Total, _Timeout, Acc) when byte_size(Acc) >= Total ->
    {ok, Acc};
recv_all(Drv, SId, Total, Timeout, Acc) ->
    case nquic_ctx_driver:recv(Drv, SId, Timeout) of
        {ok, Bin, _Fin} -> recv_all(Drv, SId, Total, Timeout, <<Acc/binary, Bin/binary>>);
        {error, _} = Err -> Err
    end.

conf_dir() ->
    SrcFile = code:which(?MODULE),
    ProjectRoot = find_project_root(filename:dirname(SrcFile)),
    filename:join([ProjectRoot, "test", "conf"]).

find_project_root(Dir) ->
    case filelib:is_file(filename:join(Dir, "rebar.config")) of
        true -> Dir;
        false -> find_project_root(filename:dirname(Dir))
    end.

try_ignore(Fun) ->
    try
        Fun()
    catch
        _:_ -> ok
    end.
