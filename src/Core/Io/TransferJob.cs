// PSTerm - TransferJob.cs
// Runs one file transfer on a thread of its own, on the line of a terminal session, and lets the window
// look at it (progress, finished, result) and cancel it. The window never waits for the transfer.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.IO;
using System.Threading;

namespace PSTerm.Transfer
{
    public sealed class TransferJob
    {
        private readonly TerminalSession _session;
        private readonly TransferOptions _options;
        private readonly Thread _thread;
        private volatile TransferProgress _progress;
        private volatile TransferResult _result;

        public readonly string Protocol;
        public readonly bool Sending;
        public readonly string Path;

        private TransferJob(TerminalSession session, string protocol, bool sending, string path, TransferOptions options, ThreadStart work)
        {
            _session = session; Protocol = protocol; Sending = sending; Path = path; _options = options;
            _progress = new TransferProgress();
            _options.OnProgress = delegate (TransferProgress p) { _progress = p; };
            _thread = new Thread(work);
            _thread.IsBackground = true;
            _thread.Name = "PSTerm file transfer";
        }

        public bool Done { get { return _result != null; } }
        public TransferResult Result { get { return _result; } }
        public TransferProgress Progress { get { return _progress; } }
        public void Cancel() { _options.Cancel = true; }

        /// <summary>
        /// Send a file. protocol is "xmodem" (128-byte blocks), "xmodem-1k" or "ymodem".
        /// </summary>
        public static TransferJob StartSend(TerminalSession session, string protocol, string path, TransferOptions options)
        {
            if (session == null) throw new ArgumentNullException("session");
            if (string.IsNullOrEmpty(path)) throw new ArgumentNullException("path");
            string kind = (protocol ?? "").ToLowerInvariant();
            if (kind != "xmodem" && kind != "xmodem-1k" && kind != "ymodem") throw new ArgumentException("Unknown protocol '" + protocol + "'.");
            if (!File.Exists(path)) throw new FileNotFoundException("The file does not exist.", path);
            if (options == null) options = new TransferOptions();
            options.Use1K = (kind != "xmodem");

            Stream data = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            QueueLink link;
            try { link = session.BeginTransfer(); }
            catch (Exception) { data.Dispose(); throw; }

            TransferJob job = null;
            ThreadStart work = delegate
            {
                TransferResult r;
                try
                {
                    if (kind == "ymodem") r = FileTransfer.SendYModem(link, data, System.IO.Path.GetFileName(path), File.GetLastWriteTimeUtc(path), options);
                    else r = FileTransfer.SendXModem(link, data, System.IO.Path.GetFileName(path), options);
                }
                catch (Exception ex) { r = new TransferResult(); r.Error = ex.Message; FileTransfer.AbortLink(link); }
                finally { data.Dispose(); session.EndTransfer(); }
                job._result = r;
            };
            job = new TransferJob(session, kind, true, path, options, work);
            job._thread.Start();
            return job;
        }

        /// <summary>
        /// Receive a file. xmodem: into the file named by path (the protocol carries no name).
        /// ymodem: into the folder named by path, under the name the sender gives (made safe).
        /// </summary>
        public static TransferJob StartReceive(TerminalSession session, string protocol, string path, bool overwrite, TransferOptions options)
        {
            if (session == null) throw new ArgumentNullException("session");
            if (string.IsNullOrEmpty(path)) throw new ArgumentNullException("path");
            string kind = (protocol ?? "").ToLowerInvariant();
            if (kind != "xmodem" && kind != "ymodem") throw new ArgumentException("Unknown protocol '" + protocol + "'.");
            if (options == null) options = new TransferOptions();

            Stream output = null;
            if (kind == "xmodem")
            {
                if (File.Exists(path) && !overwrite) throw new IOException("The file '" + path + "' already exists.");
                // Beside the real name until the file is whole: a failed transfer must not destroy the file it was to replace.
                output = new FileStream(path + ".part", FileMode.Create, FileAccess.Write, FileShare.Read);
            }
            else if (!Directory.Exists(path)) throw new DirectoryNotFoundException("The folder '" + path + "' does not exist.");

            QueueLink link;
            try { link = session.BeginTransfer(); }
            catch (Exception) { if (output != null) output.Dispose(); throw; }

            TransferJob job = null;
            DirectorySink sink = kind == "ymodem" ? new DirectorySink(path, overwrite) : null;
            ThreadStart work = delegate
            {
                TransferResult r;
                try
                {
                    if (kind == "ymodem") r = FileTransfer.ReceiveYModem(link, sink, options);
                    else r = FileTransfer.ReceiveXModem(link, output, System.IO.Path.GetFileName(path), options);
                }
                catch (Exception ex) { r = new TransferResult(); r.Error = ex.Message; FileTransfer.AbortLink(link); }
                finally
                {
                    if (output != null) output.Dispose();
                    session.EndTransfer();
                }
                // A file that did not arrive whole is not left behind to be mistaken for the real one - and the one it was to
                // replace is still there.
                if (kind == "xmodem")
                {
                    try
                    {
                        if (r.Success) { if (File.Exists(path)) File.Delete(path); File.Move(path + ".part", path); }
                        else File.Delete(path + ".part");
                    }
                    catch (Exception ex2) { r.Success = false; r.Error = "The received file could not be put in place: " + ex2.Message; }
                }
                if (!r.Success && sink != null && sink.Partial != null) { try { File.Delete(sink.Partial); } catch (Exception) { } }
                if (sink != null && r.Success) { r.Files.Clear(); r.Files.AddRange(sink.Paths); }
                if (sink != null && r.Success && sink.Partial != null) { try { sink.Done(); } catch (Exception) { } }
                job._result = r;
            };
            job = new TransferJob(session, kind, false, path, options, work);
            job._thread.Start();
            return job;
        }
    }
}
