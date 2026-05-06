using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace NetworkTrafficAnalyzer
{
    public class Packet
    {
        public string PayloadHash { get; set; }
        public byte[] Data { get; set; }
        public bool IsMalicious { get; set; }

        public Packet(string payloadHash, byte[] data)
        {
            PayloadHash = payloadHash;
            Data = data;
            IsMalicious = false;
        }

        public static bool operator ==(Packet p1, Packet p2)
        {
            if (ReferenceEquals(p1, p2)) return true;
            if (p1 is null || p2 is null) return false;
            return p1.PayloadHash == p2.PayloadHash;
        }

        public static bool operator !=(Packet p1, Packet p2)
        {
            return !(p1 == p2);
        }

        public override bool Equals(object obj)
        {
            return obj is Packet packet && this == packet;
        }

        public override int GetHashCode()
        {
            return PayloadHash?.GetHashCode() ?? 0;
        }
    }

    public class CircularBuffer<T>
    {
        private Queue<T> _queue;
        private int _capacity;

        public CircularBuffer(int capacity)
        {
            _capacity = capacity;
            _queue = new Queue<T>(capacity);
        }

        public void Add(T item)
        {
            if (_queue.Count >= _capacity)
                _queue.Dequeue();
            _queue.Enqueue(item);
        }

        public T[] GetAll()
        {
            return _queue.ToArray();
        }
    }

    public delegate void PacketProcessingDelegate(Packet packet);
    public delegate void ThreatEventHandler(string threatData);

    public class TrafficProcessor
    {
        public event ThreatEventHandler ThreatDetected;

        public void Log(Packet packet)
        {
            Console.WriteLine($"[LOG] Получен пакет с хэшем {packet.PayloadHash}");
        }

        public void Validate(Packet packet)
        {
            Console.WriteLine($"[VALIDATE] Проверка пакета {packet.PayloadHash}");
            if (packet.PayloadHash.Contains("MALICIOUS") || packet.Data.Any(b => b == 0xFF))
            {
                packet.IsMalicious = true;
                ThreatDetected?.Invoke($"Обнаружен вредоносный паттерн в пакете {packet.PayloadHash}");
            }
        }

        public void Decrypt(Packet packet)
        {
            Console.WriteLine($"[DECRYPT] Расшифровка пакета {packet.PayloadHash}");
            for (int i = 0; i < packet.Data.Length; i++)
                packet.Data[i] ^= 0xAA;
        }
    }

    public class Firewall
    {
        public void HandleThreat(string threatData)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[FIREWALL] УГРОЗА ЗАБЛОКИРОВАНА: {threatData}");
            Console.ResetColor();
        }
    }
}

namespace TaskSchedulerPro
{
    public class TimeSlot
    {
        public DateTime Start { get; set; }
        public DateTime End { get; set; }

        public TimeSlot(DateTime start, DateTime end)
        {
            Start = start;
            End = end;
        }

        public static bool operator &(TimeSlot t1, TimeSlot t2)
        {
            return t1.Start < t2.End && t2.Start < t1.End;
        }

        public override string ToString()
        {
            return $"{Start:HH:mm} - {End:HH:mm}";
        }
    }

    public class Task
    {
        public string Name { get; set; }
        public TimeSlot Slot { get; set; }
        public int Duration { get; set; }
        public List<Task> Dependencies { get; set; }

        public event Action<Task> TaskStarted;
        public event Action<Task> TaskCompleted;

        public Task(string name, DateTime start, int durationMinutes)
        {
            Name = name;
            Duration = durationMinutes;
            Slot = new TimeSlot(start, start.AddMinutes(durationMinutes));
            Dependencies = new List<Task>();
        }

        public void Execute()
        {
            TaskStarted?.Invoke(this);
            Console.WriteLine($"  Выполнение задачи: {Name} ({Slot})");
            System.Threading.Thread.Sleep(100);
            TaskCompleted?.Invoke(this);
        }
    }

    public class Scheduler
    {
        public SortedDictionary<DateTime, Task> TaskSchedule { get; private set; }

        public Scheduler()
        {
            TaskSchedule = new SortedDictionary<DateTime, Task>();
        }

        public void AddTask(Task task)
        {
            TaskSchedule[task.Slot.Start] = task;
            task.TaskCompleted += OnTaskCompleted;
        }

        private void OnTaskCompleted(Task completedTask)
        {
            Console.WriteLine($"  Задача завершена: {completedTask.Name}");

            foreach (var task in TaskSchedule.Values)
            {
                if (task.Dependencies.Contains(completedTask) && AreDependenciesMet(task))
                {
                    Console.WriteLine($"  Автоматический запуск зависимой задачи: {task.Name}");
                    task.Execute();
                }
            }
        }

        public List<TimeSlot> FindFreeSlots(Predicate<Task> predicate, DateTime workStart, DateTime workEnd)
        {
            var freeSlots = new List<TimeSlot>();
            var currentTime = workStart;

            foreach (var task in TaskSchedule.Values.OrderBy(t => t.Slot.Start))
            {
                if (currentTime < task.Slot.Start)
                {
                    var slot = new TimeSlot(currentTime, task.Slot.Start);
                    if (predicate(new Task("СвободноеОкно", slot.Start, 0)))
                        freeSlots.Add(slot);
                }
                currentTime = task.Slot.End > currentTime ? task.Slot.End : currentTime;
            }

            if (currentTime < workEnd)
                freeSlots.Add(new TimeSlot(currentTime, workEnd));

            return freeSlots;
        }

        private bool AreDependenciesMet(Task task)
        {
            return task.Dependencies.All(dep => dep.Slot.End <= DateTime.Now);
        }
    }
}

namespace VirtualVFS
{
    public class File
    {
        public string Name { get; set; }
        public long Size { get; set; }
        public int ReadCount { get; private set; }

        public File(string name, long size)
        {
            Name = name;
            Size = size;
            ReadCount = 0;
        }

        public void Read()
        {
            ReadCount++;
        }

        public override string ToString()
        {
            return $"{Name} ({Size} байт, прочитано {ReadCount} раз)";
        }
    }

    public class Directory
    {
        public string Name { get; set; }
        public List<File> Files { get; set; }
        public Dictionary<string, Directory> Subdirectories { get; set; }

        public event Action<File, string> OnFileAccess;

        public Directory(string name)
        {
            Name = name;
            Files = new List<File>();
            Subdirectories = new Dictionary<string, Directory>();
        }

        public static Directory operator +(Directory d1, Directory d2)
        {
            var merged = new Directory($"{d1.Name}+{d2.Name}");

            foreach (var file in d1.Files)
                merged.Files.Add(new File(file.Name, file.Size));

            foreach (var file in d2.Files)
            {
                var existing = merged.Files.Find(f => f.Name == file.Name);
                if (existing != null)
                {
                    merged.Files.Remove(existing);
                    merged.Files.Add(new File($"{file.Name}_конфликт", file.Size));
                }
                else
                    merged.Files.Add(new File(file.Name, file.Size));
            }

            foreach (var sub in d1.Subdirectories)
                merged.Subdirectories[sub.Key] = sub.Value;

            foreach (var sub in d2.Subdirectories)
                merged.Subdirectories[sub.Key] = sub.Value;

            return merged;
        }

        public static bool operator >(Directory d1, Directory d2)
        {
            return d1.GetTotalSize() > d2.GetTotalSize();
        }

        public static bool operator <(Directory d1, Directory d2)
        {
            return d1.GetTotalSize() < d2.GetTotalSize();
        }

        public long GetTotalSize()
        {
            long total = Files.Sum(f => f.Size);
            foreach (var sub in Subdirectories.Values)
                total += sub.GetTotalSize();
            return total;
        }

        public List<File> Search(Predicate<File> criteria)
        {
            var results = new List<File>();
            SearchRecursive(criteria, results);
            return results;
        }

        private void SearchRecursive(Predicate<File> criteria, List<File> results)
        {
            foreach (var file in Files)
            {
                if (criteria(file))
                {
                    results.Add(file);
                    OnFileAccess?.Invoke(file, $"Найдено при поиске в {Name}");
                }
            }

            foreach (var sub in Subdirectories.Values)
                sub.SearchRecursive(criteria, results);
        }

        public File ReadFile(string fileName)
        {
            var file = Files.Find(f => f.Name == fileName);
            if (file != null)
            {
                file.Read();
                OnFileAccess?.Invoke(file, $"Чтение файла {fileName} из {Name}");
            }
            return file;
        }

        public void AddSubdirectory(Directory dir)
        {
            Subdirectories[dir.Name] = dir;
        }

        public void Display(int indent = 0)
        {
            Console.WriteLine($"{new string(' ', indent)}Папка {Name}/ (Всего: {GetTotalSize()} байт)");
            foreach (var file in Files)
                Console.WriteLine($"{new string(' ', indent + 2)}Файл {file}");
            foreach (var sub in Subdirectories.Values)
                sub.Display(indent + 2);
        }
    }

    public class LoggerSystem
    {
        public void OnFileAccessed(File file, string action)
        {
            Console.WriteLine($"[LOGGER] {action}: {file.Name} (Прочитано раз: {file.ReadCount})");
        }
    }
}

namespace PipelineEngine
{
    public class DataPacket
    {
        public int HeaderId { get; set; }
        public byte[] Data { get; set; }
        public bool IsComplete { get; set; }
        public string Error { get; set; }

        public DataPacket(int headerId, byte[] data)
        {
            HeaderId = headerId;
            Data = data;
            IsComplete = true;
        }

        public static DataPacket operator +(DataPacket p1, DataPacket p2)
        {
            if (p1.HeaderId != p2.HeaderId)
                throw new InvalidOperationException("Невозможно объединить пакеты с разными ID заголовков");

            var mergedData = new byte[p1.Data.Length + p2.Data.Length];
            Buffer.BlockCopy(p1.Data, 0, mergedData, 0, p1.Data.Length);
            Buffer.BlockCopy(p2.Data, 0, mergedData, p1.Data.Length, p2.Data.Length);

            return new DataPacket(p1.HeaderId, mergedData);
        }
    }

    public delegate DataPacket PipelineStage(DataPacket packet);
    public delegate void ProcessingErrorEventHandler(DataPacket packet, Exception ex);

    public class PipelineProcessor
    {
        private Queue<DataPacket> _incomingQueue;
        private PriorityQueue<DataPacket, int> _priorityQueue;
        private List<PipelineStage> _pipeline;

        public event ProcessingErrorEventHandler ProcessingFailed;

        public PipelineProcessor()
        {
            _incomingQueue = new Queue<DataPacket>();
            _priorityQueue = new PriorityQueue<DataPacket, int>();
            _pipeline = new List<PipelineStage>();
        }

        public void AddStage(PipelineStage stage)
        {
            _pipeline.Add(stage);
        }

        public void AddPacket(DataPacket packet, bool isCritical = false)
        {
            if (isCritical)
                _priorityQueue.Enqueue(packet, 0);
            else
                _incomingQueue.Enqueue(packet);
        }

        public void ProcessNext()
        {
            DataPacket packet = null;
            bool isPriority = _priorityQueue.Count > 0;

            if (isPriority)
                packet = _priorityQueue.Dequeue();
            else if (_incomingQueue.Count > 0)
                packet = _incomingQueue.Dequeue();

            if (packet != null)
            {
                Console.WriteLine($"\nОбработка пакета ID: {packet.HeaderId} (Приоритетный: {isPriority})");
                ProcessPacket(packet);
            }
        }

        private void ProcessPacket(DataPacket packet)
        {
            var currentPacket = packet;

            foreach (var stage in _pipeline)
            {
                try
                {
                    currentPacket = stage(currentPacket);
                    if (currentPacket == null)
                        throw new InvalidOperationException("Этап обработки вернул пустой пакет");
                }
                catch (Exception ex)
                {
                    currentPacket.Error = ex.Message;
                    ProcessingFailed?.Invoke(currentPacket, ex);
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"Ошибка конвейера на этапе: {ex.Message}");
                    Console.ResetColor();
                    return;
                }
            }

            Console.WriteLine($"Пакет {currentPacket.HeaderId} успешно обработан");
        }

        public void ProcessAll()
        {
            while (_incomingQueue.Count > 0 || _priorityQueue.Count > 0)
                ProcessNext();
        }
    }

    public static class PipelineStages
    {
        public static DataPacket Encrypt(DataPacket packet)
        {
            Console.WriteLine($"  Шифрование пакета {packet.HeaderId}");
            for (int i = 0; i < packet.Data.Length; i++)
                packet.Data[i] ^= 0x55;
            return packet;
        }

        public static DataPacket Compress(DataPacket packet)
        {
            Console.WriteLine($"  Сжатие пакета {packet.HeaderId}");
            packet.Data = packet.Data.Take(packet.Data.Length / 2 + 1).ToArray();
            return packet;
        }

        public static DataPacket Validate(DataPacket packet)
        {
            Console.WriteLine($"  Проверка пакета {packet.HeaderId}");
            if (packet.Data.Length == 0)
                throw new InvalidOperationException("Пустые данные пакета");
            if (packet.Data.Any(b => b == 0x00))
                throw new InvalidOperationException("Обнаружен недопустимый паттерн данных");
            return packet;
        }
    }
}

class Program
{
    static void Main()
    {
        Console.WriteLine("=".Repeat(60));
        Console.WriteLine("СИСТЕМА 04: Анализатор сетевого трафика");
        Console.WriteLine("=".Repeat(60));

        var processor = new NetworkTrafficAnalyzer.TrafficProcessor();
        var firewall = new NetworkTrafficAnalyzer.Firewall();
        processor.ThreatDetected += firewall.HandleThreat;

        var pipeline = new NetworkTrafficAnalyzer.PacketProcessingDelegate(processor.Log);
        pipeline += processor.Validate;
        pipeline += processor.Decrypt;

        var buffer = new NetworkTrafficAnalyzer.CircularBuffer<NetworkTrafficAnalyzer.Packet>(3);

        Console.WriteLine("\nОбработка пакетов:");
        var packet1 = new NetworkTrafficAnalyzer.Packet("HASH_123", new byte[] { 0x01, 0x02, 0x03 });
        var packet2 = new NetworkTrafficAnalyzer.Packet("HASH_MALICIOUS_456", new byte[] { 0xFF, 0xFF, 0xFF });
        var packet3 = new NetworkTrafficAnalyzer.Packet("HASH_789", new byte[] { 0x04, 0x05, 0x06 });
        var packet4 = new NetworkTrafficAnalyzer.Packet("HASH_101", new byte[] { 0x07, 0x08, 0x09 });

        Console.WriteLine($"Пакет1 == Пакет3? {packet1 == packet3}");
        Console.WriteLine($"Пакет1 != Пакет2? {packet1 != packet2}");

        foreach (var p in new[] { packet1, packet2, packet3, packet4 })
        {
            pipeline(p);
            buffer.Add(p);
        }

        Console.WriteLine($"\nБуфер содержит {buffer.GetAll().Length} пакетов");

        Console.WriteLine("\n\n" + "=".Repeat(60));
        Console.WriteLine("СИСТЕМА 05: Планировщик задач");
        Console.WriteLine("=".Repeat(60));

        var scheduler = new TaskSchedulerPro.Scheduler();
        var task1 = new TaskSchedulerPro.Task("Резервное копирование", DateTime.Now.AddMinutes(1), 15);
        var task2 = new TaskSchedulerPro.Task("Сжатие", DateTime.Now.AddMinutes(2), 20);
        var task3 = new TaskSchedulerPro.Task("Загрузка", DateTime.Now.AddMinutes(4), 10);

        task2.Dependencies.Add(task1);
        task3.Dependencies.Add(task2);

        scheduler.AddTask(task1);
        scheduler.AddTask(task2);
        scheduler.AddTask(task3);

        Console.WriteLine($"Пересечение Task1 и Task2? {(task1.Slot & task2.Slot)}");
        Console.WriteLine($"Пересечение Task1 и Task3? {(task1.Slot & task3.Slot)}");

        var freeSlots = scheduler.FindFreeSlots(t => true, DateTime.Now, DateTime.Now.AddHours(1));
        Console.WriteLine($"Свободные окна: {freeSlots.Count}");

        Console.WriteLine("\nЗапуск планировщика:");
        task1.Execute();

        Console.WriteLine("\n\n" + "=".Repeat(60));
        Console.WriteLine("СИСТЕМА 06: Реактивный Файловый Менеджер");
        Console.WriteLine("=".Repeat(60));

        var root = new VirtualVFS.Directory("root");
        var docs = new VirtualVFS.Directory("Documents");
        var downloads = new VirtualVFS.Directory("Downloads");

        var file1 = new VirtualVFS.File("readme.txt", 1024);
        var file2 = new VirtualVFS.File("data.bin", 2048);
        var file3 = new VirtualVFS.File("virus.exe", 512);

        root.Files.Add(file1);
        docs.Files.Add(file2);
        downloads.Files.Add(file3);

        root.AddSubdirectory(docs);
        root.AddSubdirectory(downloads);

        var logger = new VirtualVFS.LoggerSystem();
        root.OnFileAccess += logger.OnFileAccessed;

        Console.WriteLine("\nСтруктура файловой системы:");
        root.Display();

        var merged = root + docs;
        Console.WriteLine($"\nroot > docs? {root > docs}");

        var suspiciousFiles = root.Search(f => f.Name.Contains("virus") || f.Size > 1500);
        Console.WriteLine($"\nНайдено подозрительных файлов: {suspiciousFiles.Count}");

        root.ReadFile("readme.txt");
        root.ReadFile("data.bin");

        Console.WriteLine("\n\n" + "=".Repeat(60));
        Console.WriteLine("СИСТЕМА 07: Процессор Потоковых Данных");
        Console.WriteLine("=".Repeat(60));

        var pipelineProcessor = new PipelineEngine.PipelineProcessor();
        pipelineProcessor.ProcessingFailed += (packet, ex) =>
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"СОБЫТИЕ: Ошибка обработки пакета {packet.HeaderId}: {ex.Message}");
            Console.ResetColor();
        };

        pipelineProcessor.AddStage(PipelineEngine.PipelineStages.Encrypt);
        pipelineProcessor.AddStage(PipelineEngine.PipelineStages.Compress);
        pipelineProcessor.AddStage(PipelineEngine.PipelineStages.Validate);

        var normalPacket = new PipelineEngine.DataPacket(1, new byte[] { 0x01, 0x02, 0x03, 0x04 });
        var partialPacket1 = new PipelineEngine.DataPacket(2, new byte[] { 0x11, 0x12 });
        var partialPacket2 = new PipelineEngine.DataPacket(2, new byte[] { 0x13, 0x14 });
        var invalidPacket = new PipelineEngine.DataPacket(3, new byte[] { 0x00, 0x01 });

        var mergedPacket = partialPacket1 + partialPacket2;
        Console.WriteLine($"Склеенные пакеты ID {mergedPacket.HeaderId}, размер {mergedPacket.Data.Length}");

        pipelineProcessor.AddPacket(normalPacket);
        pipelineProcessor.AddPacket(invalidPacket);
        pipelineProcessor.AddPacket(mergedPacket);
        pipelineProcessor.AddPacket(new PipelineEngine.DataPacket(4, new byte[] { 0xAA, 0xBB }), true);

        pipelineProcessor.ProcessAll();

        Console.WriteLine("\nВсе системы успешно протестированы!");
    }
}

public static class StringExtensions
{
    public static string Repeat(this string str, int count)
    {
        return new string(str[0], count);
    }
}