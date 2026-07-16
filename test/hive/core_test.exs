defmodule Hive.CoreTest do
  use ExUnit.Case, async: false

  alias Hive.Core

  defp tmp_dir(name) do
    dir =
      Path.join(System.tmp_dir!(), "hive_core_test_#{name}_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(dir) end)
    dir
  end

  describe "create / append / get / length" do
    test "create returns writable pid" do
      path = tmp_dir("create")
      {:ok, pid} = Hive.create(path)
      assert is_pid(pid)
      assert Core.length(pid) == 0
      Hive.close(pid)
    end

    test "append single block, get it back" do
      path = tmp_dir("append_single")
      {:ok, pid} = Hive.create(path)
      {:ok, 1} = Hive.append(pid, "hello")
      assert {:ok, "hello"} = Hive.get(pid, 0)
      assert Hive.length(pid) == 1
      Hive.close(pid)
    end

    test "append list of blocks" do
      path = tmp_dir("append_list")
      {:ok, pid} = Hive.create(path)
      {:ok, 3} = Hive.append(pid, ["a", "bb", "ccc"])
      assert {:ok, "a"} = Hive.get(pid, 0)
      assert {:ok, "bb"} = Hive.get(pid, 1)
      assert {:ok, "ccc"} = Hive.get(pid, 2)
      assert Hive.length(pid) == 3
      Hive.close(pid)
    end

    test "get out of range returns error" do
      path = tmp_dir("get_oor")
      {:ok, pid} = Hive.create(path)
      Hive.append(pid, "x")
      assert {:error, :out_of_range} = Hive.get(pid, 1)
      Hive.close(pid)
    end

    test "head_length matches length for writer" do
      path = tmp_dir("head_len")
      {:ok, pid} = Hive.create(path)
      Hive.append(pid, ["a", "b", "c"])
      assert Hive.head_length(pid) == 3
      assert Hive.length(pid) == 3
      Hive.close(pid)
    end

    test "info map has expected fields" do
      path = tmp_dir("info")
      {:ok, pid} = Hive.create(path)
      Hive.append(pid, "data")
      info = Hive.info(pid)

      assert %{
               public_key: pk,
               discovery_key: dk,
               length: 1,
               head_length: 1,
               writable: true,
               path: ^path
             } = info

      assert byte_size(pk) == 32
      assert byte_size(dk) == 32
      Hive.close(pid)
    end
  end

  describe "reopen" do
    test "close and open same path restores length and head, stays writable" do
      path = tmp_dir("reopen")
      {:ok, pid} = Hive.create(path)
      Hive.append(pid, ["block0", "block1", "block2"])
      head_before = Core.head(pid)
      Hive.close(pid)

      {:ok, pid2} = Hive.open(path)
      assert Hive.length(pid2) == 3
      assert Hive.head_length(pid2) == 3
      assert Core.head(pid2) == head_before
      assert {:ok, "block0"} = Hive.get(pid2, 0)
      assert {:ok, "block2"} = Hive.get(pid2, 2)
      info = Hive.info(pid2)
      assert info.writable == true
      Hive.close(pid2)
    end

    test "can continue appending after reopen" do
      path = tmp_dir("reopen_append")
      {:ok, pid} = Hive.create(path)
      Hive.append(pid, "first")
      Hive.close(pid)

      {:ok, pid2} = Hive.open(path)
      {:ok, 2} = Hive.append(pid2, "second")
      assert {:ok, "first"} = Hive.get(pid2, 0)
      assert {:ok, "second"} = Hive.get(pid2, 1)
      Hive.close(pid2)
    end
  end

  describe "reader flow" do
    test "insert_verified happy path: reader receives blocks from writer" do
      writer_path = tmp_dir("reader_writer")
      reader_path = tmp_dir("reader_reader")

      {:ok, wpid} = Hive.create(writer_path)
      blocks = for i <- 0..4, do: "block#{i}"
      {:ok, 5} = Hive.append(wpid, blocks)

      pub_key = Hive.public_key(wpid)
      writer_head = Core.head(wpid)

      {:ok, rpid} = Hive.reader(pub_key, reader_path)

      for i <- 0..4 do
        {:ok, block, proof_nodes} = Core.proof(wpid, i)
        expected_length = i + 1

        assert {:ok, ^expected_length} =
                 Core.insert_verified(rpid, i, block, proof_nodes, writer_head)
      end

      assert Hive.length(rpid) == 5

      for i <- 0..4 do
        expected = "block#{i}"
        assert {:ok, ^expected} = Hive.get(rpid, i)
      end

      Hive.close(wpid)
      Hive.close(rpid)
    end

    test "insert_verified rejects wrong index" do
      writer_path = tmp_dir("wrong_idx_writer")
      reader_path = tmp_dir("wrong_idx_reader")

      {:ok, wpid} = Hive.create(writer_path)
      Hive.append(wpid, ["a", "b", "c"])
      pub_key = Hive.public_key(wpid)
      writer_head = Core.head(wpid)

      {:ok, rpid} = Hive.reader(pub_key, reader_path)
      {:ok, block, proof_nodes} = Core.proof(wpid, 1)

      assert {:error, :wrong_index} =
               Core.insert_verified(rpid, 1, block, proof_nodes, writer_head)

      Hive.close(wpid)
      Hive.close(rpid)
    end

    test "insert_verified rejects tampered block" do
      writer_path = tmp_dir("tamper_block_writer")
      reader_path = tmp_dir("tamper_block_reader")

      {:ok, wpid} = Hive.create(writer_path)
      Hive.append(wpid, ["hello"])
      pub_key = Hive.public_key(wpid)
      writer_head = Core.head(wpid)

      {:ok, rpid} = Hive.reader(pub_key, reader_path)
      {:ok, _block, proof_nodes} = Core.proof(wpid, 0)

      assert {:error, _} = Core.insert_verified(rpid, 0, "tampered", proof_nodes, writer_head)

      Hive.close(wpid)
      Hive.close(rpid)
    end

    test "insert_verified rejects tampered head signature" do
      writer_path = tmp_dir("tamper_head_writer")
      reader_path = tmp_dir("tamper_head_reader")

      {:ok, wpid} = Hive.create(writer_path)
      Hive.append(wpid, ["data"])
      pub_key = Hive.public_key(wpid)
      writer_head = Core.head(wpid)

      bad_head = %{writer_head | signature: :crypto.strong_rand_bytes(64)}

      {:ok, rpid} = Hive.reader(pub_key, reader_path)
      {:ok, block, proof_nodes} = Core.proof(wpid, 0)

      assert {:error, :invalid_signature} =
               Core.insert_verified(rpid, 0, block, proof_nodes, bad_head)

      Hive.close(wpid)
      Hive.close(rpid)
    end

    test "append on reader returns not_writable" do
      path = tmp_dir("reader_not_writable")
      kp = Hiveswarm.Crypto.generate_key_pair()
      {:ok, rpid} = Hive.reader(kp.public_key, path)
      assert {:error, :not_writable} = Hive.append(rpid, "data")
      Hive.close(rpid)
    end
  end

  describe "adopt_head" do
    test "adopt_head accepts valid newer head" do
      writer_path = tmp_dir("adopt_writer")
      reader_path = tmp_dir("adopt_reader")

      {:ok, wpid} = Hive.create(writer_path)
      Hive.append(wpid, ["x", "y"])
      pub_key = Hive.public_key(wpid)
      writer_head = Core.head(wpid)

      {:ok, rpid} = Hive.reader(pub_key, reader_path)
      assert :adopted = Core.adopt_head(rpid, writer_head)
      assert Hive.head_length(rpid) == 2

      Hive.close(wpid)
      Hive.close(rpid)
    end

    test "adopt_head ignores head not newer than current" do
      writer_path = tmp_dir("adopt_ignore_writer")
      reader_path = tmp_dir("adopt_ignore_reader")

      {:ok, wpid} = Hive.create(writer_path)
      Hive.append(wpid, ["a"])
      pub_key = Hive.public_key(wpid)
      head1 = Core.head(wpid)

      {:ok, rpid} = Hive.reader(pub_key, reader_path)
      :adopted = Core.adopt_head(rpid, head1)
      assert :ignored = Core.adopt_head(rpid, head1)

      Hive.close(wpid)
      Hive.close(rpid)
    end

    test "adopt_head rejects invalid signature" do
      path = tmp_dir("adopt_bad_sig")
      kp = Hiveswarm.Crypto.generate_key_pair()
      {:ok, rpid} = Hive.reader(kp.public_key, path)

      bad_head = %{
        length: 5,
        root_hash: :crypto.strong_rand_bytes(32),
        signature: :crypto.strong_rand_bytes(64)
      }

      assert {:error, :invalid_signature} = Core.adopt_head(rpid, bad_head)
      Hive.close(rpid)
    end
  end

  describe "whereis" do
    test "whereis finds a running core by discovery key" do
      path = tmp_dir("whereis")
      {:ok, pid} = Hive.create(path)
      dk = Hive.discovery_key(pid)
      assert Hive.whereis(dk) == pid
      Hive.close(pid)
    end

    test "whereis returns nil for unknown discovery key" do
      assert Hive.whereis(:crypto.strong_rand_bytes(32)) == nil
    end
  end
end
