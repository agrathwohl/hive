# Local demo: Hive <-> Hypercore replication through bridge.js.
#
#   (cd examples/hypercore && npm install)
#   mix run --no-start examples/hypercore/demo.exs

Application.put_env(:hive, :transport, Hiveswarm.Transport.TcpPlain)
{:ok, _} = Application.ensure_all_started(:hive)

bridge = Path.join(__DIR__, "bridge.js")
dir = Path.join(System.tmp_dir!(), "hive-hypercore-demo-#{System.unique_integer([:positive])}")
hex = &Base.encode16(&1, case: :lower)

IO.puts("== Hive writer -> Hypercore ==")
{:ok, log} = Hive.create(Path.join(dir, "writer"))
{:ok, 3} = Hive.append(log, ["hello", "from", "hive"])
hive_key = hex.(Hive.MerkleTree.key(Hive.public_key(log)))
IO.puts("hive key:       #{hive_key}")

args = [
  bridge,
  "pull",
  "127.0.0.1",
  "#{Hive.Replication.Listener.port()}",
  hex.(Hive.public_key(log))
]

{out, 0} = System.cmd("node", args, stderr_to_stdout: true)
IO.write(out)
true = String.contains?(out, "hypercore key:  #{hive_key}")

IO.puts("\n== Hypercore writer -> Hive reader ==")

node =
  Port.open({:spawn_executable, System.find_executable("node")}, [
    :binary,
    {:line, 1024},
    args: [bridge, "serve", "hello", "from", "hypercore"]
  ])

[bridge_port, signer, hypercore_key] =
  receive do
    {^node, {:data, {:eol, "READY " <> ready}}} -> String.split(ready)
  after
    30_000 -> raise "bridge did not start"
  end

IO.puts("hypercore key:  #{hypercore_key}")
{:ok, reader} = Hive.reader(Base.decode16!(signer, case: :lower), Path.join(dir, "reader"))
true = hex.(Hive.MerkleTree.key(Hive.public_key(reader))) == hypercore_key

{:ok, _session} =
  Hive.replicate(reader, "127.0.0.1", String.to_integer(bridge_port),
    transport: Hiveswarm.Transport.TcpPlain
  )

Enum.find(1..100, fn _ -> Process.sleep(100) == :ok and Hive.length(reader) == 3 end)
3 = Hive.length(reader)

for i <- 0..2 do
  {:ok, block} = Hive.get(reader, i)
  IO.puts("hive reader block #{i}: #{block}")
end

Port.close(node)
File.rm_rf!(dir)
