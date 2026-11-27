defmodule Hive.Application do
  @moduledoc """
  OTP application for Hive.

  Supervises the core registry, per-log core processes, and replication
  sessions.
  """

  use Application

  @impl true
  def start(_type, _args) do
    children = [
      {Registry, keys: :unique, name: Hive.Registry},
      {DynamicSupervisor, name: Hive.CoreSupervisor, strategy: :one_for_one},
      {DynamicSupervisor,
       name: Hive.SessionSupervisor, strategy: :one_for_one, max_children: 256},
      Hive.Replication.Listener
    ]

    opts = [strategy: :one_for_one, name: Hive.Supervisor]
    Supervisor.start_link(children, opts)
  end
end
