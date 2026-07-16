defmodule Hive.ReplicationTest do
  use ExUnit.Case, async: false

  alias Hive.Replication.Listener

  @timeout 5_000

  defp tmp_dir do
    base = System.tmp_dir!()
    id = System.unique_integer([:positive])
    path = Path.join(base, "hive_rep_test_#{id}")
    File.mkdir_p!(path)
    path
  end

  defp await_length(core, expected, deadline \\ nil) do
    deadline = deadline || System.monotonic_time(:millisecond) + @timeout

    if Hive.length(core) >= expected do
      true
    else
      now = System.monotonic_time(:millisecond)

      if now >= deadline do
        false
      else
        Process.sleep(20)
        await_length(core, expected, deadline)
      end
    end
  end

  describe "TcpPlain transport" do
    test "full sync: reader converges 10 blocks" do
      writer_dir = tmp_dir()
      reader_dir = tmp_dir()

      on_exit(fn ->
        File.rm_rf(writer_dir)
        File.rm_rf(reader_dir)
      end)

      {:ok, writer} = Hive.create(writer_dir)
      blocks = for i <- 1..10, do: "block-plain-#{i}"
      {:ok, 10} = Hive.append(writer, blocks)

      port = Listener.port()
      pub = Hive.public_key(writer)
      {:ok, reader} = Hive.reader(pub, reader_dir)

      on_exit(fn ->
        if Process.alive?(writer), do: Hive.close(writer)
        if Process.alive?(reader), do: Hive.close(reader)
      end)

      {:ok, _session} = Hive.replicate(reader, "127.0.0.1", port)

      assert await_length(reader, 10)

      for i <- 0..9 do
        {:ok, wb} = Hive.get(writer, i)
        {:ok, rb} = Hive.get(reader, i)
        assert wb == rb
      end
    end

    test "live append: reader converges new blocks without reconnect" do
      writer_dir = tmp_dir()
      reader_dir = tmp_dir()

      on_exit(fn ->
        File.rm_rf(writer_dir)
        File.rm_rf(reader_dir)
      end)

      {:ok, writer} = Hive.create(writer_dir)
      blocks = for i <- 1..5, do: "live-plain-#{i}"
      {:ok, 5} = Hive.append(writer, blocks)

      port = Listener.port()
      pub = Hive.public_key(writer)
      {:ok, reader} = Hive.reader(pub, reader_dir)

      on_exit(fn ->
        if Process.alive?(writer), do: Hive.close(writer)
        if Process.alive?(reader), do: Hive.close(reader)
      end)

      {:ok, _session} = Hive.replicate(reader, "127.0.0.1", port)
      assert await_length(reader, 5)

      more = for i <- 6..8, do: "live-plain-#{i}"
      {:ok, 8} = Hive.append(writer, more)

      assert await_length(reader, 8)
    end

    test "reader restart: resumes after reopen and converges" do
      writer_dir = tmp_dir()
      reader_dir = tmp_dir()

      on_exit(fn ->
        File.rm_rf(writer_dir)
        File.rm_rf(reader_dir)
      end)

      {:ok, writer} = Hive.create(writer_dir)
      blocks = for i <- 1..6, do: "restart-plain-#{i}"
      {:ok, 6} = Hive.append(writer, blocks)

      on_exit(fn ->
        if Process.alive?(writer), do: Hive.close(writer)
      end)

      port = Listener.port()
      pub = Hive.public_key(writer)

      {:ok, reader1} = Hive.reader(pub, reader_dir)
      {:ok, _} = Hive.replicate(reader1, "127.0.0.1", port)
      assert await_length(reader1, 6)
      Hive.close(reader1)

      {:ok, 9} = Hive.append(writer, ["extra-1", "extra-2", "extra-3"])

      {:ok, reader2} = Hive.open(reader_dir)

      on_exit(fn ->
        if Process.alive?(reader2), do: Hive.close(reader2)
      end)

      {:ok, _} = Hive.replicate(reader2, "127.0.0.1", port)
      assert await_length(reader2, 9)
    end

    test "session exits cleanly when its core is closed" do
      writer_dir = tmp_dir()
      reader_dir = tmp_dir()

      on_exit(fn ->
        File.rm_rf(writer_dir)
        File.rm_rf(reader_dir)
      end)

      {:ok, writer} = Hive.create(writer_dir)
      {:ok, 3} = Hive.append(writer, ["a", "b", "c"])

      port = Listener.port()
      pub = Hive.public_key(writer)
      {:ok, reader} = Hive.reader(pub, reader_dir)

      on_exit(fn ->
        if Process.alive?(writer), do: Hive.close(writer)
        if Process.alive?(reader), do: Hive.close(reader)
      end)

      {:ok, session} = Hive.replicate(reader, "127.0.0.1", port)
      assert await_length(reader, 3)

      ref = Process.monitor(session)
      Hive.close(reader)

      # A fresh head push wakes the session, whose next Core call hits the
      # dead core and must exit cleanly instead of crashing.
      {:ok, 4} = Hive.append(writer, "d")

      assert_receive {:DOWN, ^ref, :process, ^session, _}, @timeout
    end

    test "unknown discovery key: session gets 404 and exits cleanly" do
      port = Listener.port()
      unknown_dk = :crypto.strong_rand_bytes(32)
      transport = Hiveswarm.Transport.TcpPlain
      parent = self()

      session =
        spawn_link(fn ->
          case transport.connect("127.0.0.1", port) do
            {:ok, conn} ->
              transport.send(
                conn,
                Hive.Protocol.encode(%Hive.Protocol.Open{discovery_key: unknown_dk})
              )

              result =
                case transport.recv(conn, 5_000) do
                  {:ok, data} -> Hive.Protocol.decode(data)
                  err -> err
                end

              transport.close(conn)
              send(parent, {:done, result})

            {:error, reason} ->
              send(parent, {:done, {:error, reason}})
          end
        end)

      ref = Process.monitor(session)

      assert_receive {:done, {:ok, %Hive.Protocol.Error{code: 404}}}, @timeout
      assert_receive {:DOWN, ^ref, :process, ^session, _}, @timeout
    end
  end

  describe "TcpNoise transport" do
    test "full sync over TcpNoise" do
      writer_dir = tmp_dir()
      reader_dir = tmp_dir()

      on_exit(fn ->
        File.rm_rf(writer_dir)
        File.rm_rf(reader_dir)
      end)

      noise_name = :"noise_listener_#{System.unique_integer([:positive])}"

      {:ok, noise_listener} =
        Listener.start_link(
          transport: Hiveswarm.Transport.TcpNoise,
          port: 0,
          name: noise_name
        )

      on_exit(fn ->
        if Process.alive?(noise_listener), do: GenServer.stop(noise_listener)
      end)

      {:ok, writer} = Hive.create(writer_dir)
      blocks = for i <- 1..10, do: "block-noise-#{i}"
      {:ok, 10} = Hive.append(writer, blocks)

      port = Listener.port(noise_name)
      pub = Hive.public_key(writer)
      {:ok, reader} = Hive.reader(pub, reader_dir)

      on_exit(fn ->
        if Process.alive?(writer), do: Hive.close(writer)
        if Process.alive?(reader), do: Hive.close(reader)
      end)

      {:ok, _session} =
        Hive.replicate(reader, "127.0.0.1", port, transport: Hiveswarm.Transport.TcpNoise)

      assert await_length(reader, 10)

      for i <- 0..9 do
        {:ok, wb} = Hive.get(writer, i)
        {:ok, rb} = Hive.get(reader, i)
        assert wb == rb
      end
    end
  end
end
