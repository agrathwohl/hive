defmodule Hive.SwarmTest do
  use ExUnit.Case, async: false

  @timeout 8_000

  defp tmp_dir do
    base = System.tmp_dir!()
    id = System.unique_integer([:positive])
    path = Path.join(base, "hive_swarm_test_#{id}")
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

  test "announce stores endpoint; lookup returns correct host and port" do
    dir = tmp_dir()
    on_exit(fn -> File.rm_rf(dir) end)

    {:ok, writer} = Hive.create(dir)
    on_exit(fn -> if Process.alive?(writer), do: Hive.close(writer) end)

    :ok = Hive.announce(writer)

    dk = Hive.discovery_key(writer)
    expected_port = Hive.Replication.Listener.port()

    assert {:ok, %{host: "127.0.0.1", port: ^expected_port}} = Hive.Swarm.lookup(dk)
  end

  test "connect replicates blocks from writer to reader via DHT lookup" do
    writer_dir = tmp_dir()
    reader_dir = tmp_dir()

    on_exit(fn ->
      File.rm_rf(writer_dir)
      File.rm_rf(reader_dir)
    end)

    {:ok, writer} = Hive.create(writer_dir)

    on_exit(fn -> if Process.alive?(writer), do: Hive.close(writer) end)

    blocks = for i <- 1..5, do: "swarm-block-#{i}"
    {:ok, 5} = Hive.append(writer, blocks)

    :ok = Hive.announce(writer)

    pub = Hive.public_key(writer)
    {:ok, reader} = Hive.reader(pub, reader_dir)
    on_exit(fn -> if Process.alive?(reader), do: Hive.close(reader) end)

    {:ok, _session} = Hive.connect(reader)

    assert await_length(reader, 5)

    for i <- 0..4 do
      {:ok, wb} = Hive.get(writer, i)
      {:ok, rb} = Hive.get(reader, i)
      assert wb == rb
    end
  end

  test "unannounce stops the announcer (lookup still returns from local store)" do
    dir = tmp_dir()
    on_exit(fn -> File.rm_rf(dir) end)

    {:ok, writer} = Hive.create(dir)
    on_exit(fn -> if Process.alive?(writer), do: Hive.close(writer) end)

    :ok = Hive.announce(writer)

    dk = Hive.discovery_key(writer)
    announcer_name = :"hive_swarm_announcer_#{Base.encode16(dk, case: :lower)}"

    assert is_pid(Process.whereis(announcer_name))

    :ok = Hive.unannounce(writer)

    assert Process.whereis(announcer_name) == nil
  end

  test "lookup of unknown discovery key returns :not_found" do
    unknown_dk = :crypto.strong_rand_bytes(32)
    assert :not_found = Hive.Swarm.lookup(unknown_dk)
  end
end
