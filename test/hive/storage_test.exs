defmodule Hive.StorageTest do
  use ExUnit.Case, async: true

  alias Hive.Storage

  defp tmp_dir(label) do
    base = System.tmp_dir!()
    dir = Path.join(base, "hive_storage_test_#{label}_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)
    dir
  end

  defp fake_key_pair do
    %{
      public_key: :crypto.strong_rand_bytes(32),
      secret_key: :crypto.strong_rand_bytes(32)
    }
  end

  defp reader_key_pair(pub_key) do
    %{public_key: pub_key}
  end

  defp fake_head(n) do
    %{
      length: n,
      root_hash: :crypto.strong_rand_bytes(32),
      signature: :crypto.strong_rand_bytes(64)
    }
  end

  defp fake_node_hash, do: :crypto.strong_rand_bytes(32)

  defp make_nodes(block_index) do
    leaf_flat = 2 * block_index
    [{leaf_flat, 1, fake_node_hash()}]
  end

  test "create writes key.pub and key.secret, opens file handles" do
    dir = tmp_dir("create")
    kp = fake_key_pair()

    assert {:ok, st} = Storage.create(dir, kp)
    assert Storage.public_key(st) == kp.public_key
    assert Storage.secret_key(st) == kp.secret_key
    assert Storage.block_count(st) == 0

    assert File.read!(Path.join(dir, "key.pub")) == kp.public_key
    assert File.read!(Path.join(dir, "key.secret")) == kp.secret_key
    assert {:ok, %File.Stat{mode: mode}} = File.stat(Path.join(dir, "key.secret"))
    assert Bitwise.band(mode, 0o777) == 0o600

    Storage.close(st)
  end

  test "create returns error when key.pub already present" do
    dir = tmp_dir("create_exists")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)
    Storage.close(st)

    assert {:error, :already_exists} = Storage.create(dir, kp)
  end

  test "create with reader key_pair omits key.secret" do
    dir = tmp_dir("create_reader")
    kp = fake_key_pair()
    rpk = reader_key_pair(kp.public_key)

    assert {:ok, st} = Storage.create(dir, rpk)
    assert Storage.secret_key(st) == nil
    refute File.exists?(Path.join(dir, "key.secret"))

    Storage.close(st)
  end

  test "append N blocks and get them back" do
    dir = tmp_dir("append_get")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)

    blocks = for i <- 0..4, do: "block_data_#{i}_" <> :crypto.strong_rand_bytes(16)

    st =
      Enum.reduce(Enum.with_index(blocks), st, fn {block, i}, acc ->
        nodes = make_nodes(i)
        head = fake_head(i + 1)
        {:ok, acc} = Storage.append_block(acc, i, block, nodes, head)
        acc
      end)

    assert Storage.block_count(st) == 5

    for {block, i} <- Enum.with_index(blocks) do
      assert {:ok, ^block} = Storage.get_block(st, i)
    end

    Storage.close(st)
  end

  test "reopen restores block_count, head, and keys" do
    dir = tmp_dir("reopen")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)

    block = "hello reopen"
    nodes = make_nodes(0)
    head = fake_head(1)
    {:ok, st} = Storage.append_block(st, 0, block, nodes, head)
    Storage.close(st)

    assert {:ok, st2, loaded_head} = Storage.open(dir)
    assert Storage.block_count(st2) == 1
    assert Storage.public_key(st2) == kp.public_key
    assert Storage.secret_key(st2) == kp.secret_key
    assert loaded_head.length == 1
    assert loaded_head.root_hash == head.root_hash
    assert loaded_head.signature == head.signature

    assert {:ok, ^block} = Storage.get_block(st2, 0)

    Storage.close(st2)
  end

  test "get_node returns written nodes and :missing for unwritten slots" do
    dir = tmp_dir("get_node")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)

    hash0 = fake_node_hash()
    hash2 = fake_node_hash()
    nodes = [{0, 4, hash0}, {2, 9, hash2}]
    head = fake_head(1)
    {:ok, st} = Storage.append_block(st, 0, "data", nodes, head)

    assert {:ok, {4, ^hash0}} = Storage.get_node(st, 0)
    assert {:ok, {9, ^hash2}} = Storage.get_node(st, 2)
    assert {:error, :missing} = Storage.get_node(st, 99)

    Storage.close(st)
  end

  test "crash recovery truncates extra bytes back to head.length" do
    dir = tmp_dir("crash_recovery")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)

    blocks = ["alpha", "beta", "gamma"]

    st =
      Enum.reduce(Enum.with_index(blocks), st, fn {block, i}, acc ->
        {:ok, acc} = Storage.append_block(acc, i, block, make_nodes(i), fake_head(i + 1))
        acc
      end)

    Storage.close(st)

    # Corrupt: append garbage to data, index, and a fake extra tree record,
    # WITHOUT updating head (head still says length=3).
    File.write!(Path.join(dir, "data"), "GARBAGE", [:append])
    File.write!(Path.join(dir, "index"), <<0::96>>, [:append])
    File.write!(Path.join(dir, "tree"), :crypto.strong_rand_bytes(32), [:append])

    assert {:ok, st2, loaded_head} = Storage.open(dir)
    assert Storage.block_count(st2) == 3
    assert loaded_head.length == 3

    assert {:ok, "alpha"} = Storage.get_block(st2, 0)
    assert {:ok, "beta"} = Storage.get_block(st2, 1)
    assert {:ok, "gamma"} = Storage.get_block(st2, 2)

    Storage.close(st2)
  end

  test "wrong_index rejected" do
    dir = tmp_dir("wrong_index")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)

    assert {:error, :wrong_index} =
             Storage.append_block(st, 1, "data", [], fake_head(2))

    Storage.close(st)
  end

  test "block_too_large rejected" do
    dir = tmp_dir("too_large")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)

    big = :binary.copy(<<0>>, 1_048_577)

    assert {:error, :block_too_large} =
             Storage.append_block(st, 0, big, [], fake_head(1))

    Storage.close(st)
  end

  test "reader core has no key.secret and secret_key/1 is nil" do
    dir = tmp_dir("reader_core")
    kp = fake_key_pair()
    rpk = reader_key_pair(kp.public_key)

    {:ok, st} = Storage.create(dir, rpk)
    assert Storage.secret_key(st) == nil
    Storage.close(st)

    {:ok, st2, _head} = Storage.open(dir)
    assert Storage.secret_key(st2) == nil
    assert Storage.public_key(st2) == kp.public_key
    Storage.close(st2)
  end

  test "put_head persists and is readable on reopen" do
    dir = tmp_dir("put_head")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)

    head = fake_head(0)
    :ok = Storage.put_head(st, head)
    Storage.close(st)

    {:ok, st2, loaded} = Storage.open(dir)
    assert loaded.length == 0
    assert loaded.root_hash == head.root_hash
    assert loaded.signature == head.signature
    Storage.close(st2)
  end

  test "open with no head file returns nil head" do
    dir = tmp_dir("no_head")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)
    Storage.close(st)

    {:ok, st2, head} = Storage.open(dir)
    assert head == nil
    assert Storage.block_count(st2) == 0
    Storage.close(st2)
  end

  test "get_block out of range" do
    dir = tmp_dir("out_of_range")
    kp = fake_key_pair()
    {:ok, st} = Storage.create(dir, kp)

    assert {:error, :out_of_range} = Storage.get_block(st, 0)

    Storage.close(st)
  end
end
