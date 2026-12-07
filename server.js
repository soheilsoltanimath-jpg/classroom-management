const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const db = new Database('classroom.db');
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'CHANGE_THIS_TO_A_LONG_RANDOM_SECRET';

fs.mkdirSync('uploads', { recursive: true });
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, national_id TEXT UNIQUE NOT NULL,
 name TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('teacher','student')),
 grade TEXT DEFAULT '', class_name TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS assignments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT DEFAULT '',
 due_date TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS submissions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, assignment_id INTEGER NOT NULL,
 student_id INTEGER NOT NULL, filename TEXT NOT NULL, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP,
 grade REAL, feedback TEXT DEFAULT '',
 UNIQUE(assignment_id, student_id)
);
CREATE TABLE IF NOT EXISTS quizzes (
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, grade TEXT DEFAULT '',
 questions TEXT NOT NULL, opens_at TEXT DEFAULT '', duration_minutes INTEGER DEFAULT 30,
 published INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS quiz_attempts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, quiz_id INTEGER NOT NULL, student_id INTEGER NOT NULL,
 answers TEXT NOT NULL, score REAL NOT NULL, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(quiz_id, student_id)
);
`);
const count = db.prepare("SELECT COUNT(*) n FROM users WHERE role='teacher'").get().n;
if (!count) {
  const hash = bcrypt.hashSync('ChangeMe123!', 12);
  db.prepare("INSERT INTO users(national_id,name,password_hash,role) VALUES(?,?,?,'teacher')")
    .run('admin', 'مدیر سامانه', hash);
}
app.use(express.json({limit:'2mb'}));
app.use(session({
 secret: SESSION_SECRET, resave: false, saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' }
}));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use(express.static(path.join(__dirname, 'public')));

function auth(req,res,next) {
 if (!req.session.user) return res.status(401).json({error:'ابتدا وارد سامانه شوید'});
 next();
}
function teacher(req,res,next) {
 if (!req.session.user || req.session.user.role !== 'teacher')
   return res.status(403).json({error:'دسترسی دبیر لازم است'});
 next();
}
const upload = multer({
 dest:'uploads/',
 limits:{fileSize: 10*1024*1024},
 fileFilter:(req,file,cb)=>{
   const ok = /^(image\/|application\/pdf|application\/vnd\.openxmlformats-officedocument|application\/msword)/.test(file.mimetype);
   cb(ok ? null : new Error('فقط تصویر یا فایل‌های PDF و Word مجاز است'), ok);
 }
});

app.post('/api/login',(req,res)=>{
 const {national_id,password} = req.body || {};
 const user = db.prepare('SELECT * FROM users WHERE national_id=?').get(String(national_id||'').trim());
 if (!user || !bcrypt.compareSync(String(password||''), user.password_hash))
   return res.status(401).json({error:'کد ملی یا رمز عبور اشتباه است'});
 req.session.user = {id:user.id,name:user.name,role:user.role,grade:user.grade,class_name:user.class_name};
 res.json({user:req.session.user});
});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/me',(req,res)=>res.json({user:req.session.user||null}));

app.get('/api/students',teacher,(req,res)=>{
 res.json(db.prepare("SELECT id,national_id,name,grade,class_name FROM users WHERE role='student' ORDER BY name").all());
});
app.post('/api/students',teacher,(req,res)=>{
 const {national_id,name,password,grade,class_name} = req.body||{};
 if(!/^\d{10}$/.test(String(national_id||'')) || !name || !password || String(password).length<8)
   return res.status(400).json({error:'کد ملی باید ۱۰ رقم و رمز حداقل ۸ نویسه باشد'});
 try {
  const info=db.prepare("INSERT INTO users(national_id,name,password_hash,role,grade,class_name) VALUES(?,?,?,'student',?,?)")
   .run(national_id,name,bcrypt.hashSync(password,12),grade||'',class_name||'');
  res.json({id:info.lastInsertRowid,ok:true});
 } catch(e){res.status(400).json({error:'این کد ملی قبلاً ثبت شده است'});}
});
app.post('/api/students/:id/reset-password',teacher,(req,res)=>{
 const p=String((req.body||{}).password||'');
 if(p.length<8) return res.status(400).json({error:'رمز باید حداقل ۸ نویسه باشد'});
 db.prepare('UPDATE users SET password_hash=? WHERE id=? AND role="student"').run(bcrypt.hashSync(p,12),req.params.id);
 res.json({ok:true});
});

app.get('/api/assignments',auth,(req,res)=>{
 const rows=db.prepare(`SELECT a.*,
 (SELECT COUNT(*) FROM submissions s WHERE s.assignment_id=a.id) submitted_count
 FROM assignments a ORDER BY a.id DESC`).all();
 if(req.session.user.role==='teacher') return res.json(rows);
 res.json(rows.map(({submitted_count,...a})=>a));
});
app.post('/api/assignments',teacher,(req,res)=>{
 const {title,description,due_date}=req.body||{};
 if(!title) return res.status(400).json({error:'عنوان تکلیف الزامی است'});
 const r=db.prepare('INSERT INTO assignments(title,description,due_date) VALUES(?,?,?)').run(title,description||'',due_date||'');
 res.json({id:r.lastInsertRowid,ok:true});
});
app.post('/api/assignments/:id/submit',auth,(req,res,next)=>{
 if(req.session.user.role!=='student') return res.status(403).json({error:'فقط دانش‌آموز می‌تواند تکلیف ارسال کند'});
 upload.single('file')(req,res,err=>{
  if(err) return res.status(400).json({error:err.message});
  if(!req.file) return res.status(400).json({error:'فایلی انتخاب نشده است'});
  try {
   db.prepare(`INSERT INTO submissions(assignment_id,student_id,filename) VALUES(?,?,?)
    ON CONFLICT(assignment_id,student_id) DO UPDATE SET filename=excluded.filename,submitted_at=CURRENT_TIMESTAMP,grade=NULL,feedback=''`)
    .run(req.params.id,req.session.user.id,req.file.filename);
   res.json({ok:true});
  } catch(e){res.status(400).json({error:'ارسال تکلیف انجام نشد'});}
 });
});
app.get('/api/submissions',teacher,(req,res)=>{
 res.json(db.prepare(`SELECT s.id,s.filename,s.submitted_at,s.grade,s.feedback,
 u.name student_name,u.national_id,a.title assignment_title,a.id assignment_id
 FROM submissions s JOIN users u ON u.id=s.student_id JOIN assignments a ON a.id=s.assignment_id
 ORDER BY s.submitted_at DESC`).all());
});
app.post('/api/submissions/:id/grade',teacher,(req,res)=>{
 const {grade,feedback}=req.body||{};
 if(grade!=='' && (Number(grade)<0 || Number(grade)>20 || !Number.isFinite(Number(grade))))
  return res.status(400).json({error:'نمره باید بین صفر تا ۲۰ باشد'});
 db.prepare('UPDATE submissions SET grade=?,feedback=? WHERE id=?').run(grade===''?null:Number(grade),feedback||'',req.params.id);
 res.json({ok:true});
});
app.get('/api/my-submissions',auth,(req,res)=>{
 if(req.session.user.role!=='student') return res.json([]);
 res.json(db.prepare(`SELECT s.*,a.title assignment_title FROM submissions s JOIN assignments a ON a.id=s.assignment_id WHERE s.student_id=? ORDER BY s.id DESC`).all(req.session.user.id));
});

app.post('/api/quizzes',teacher,(req,res)=>{
 const {title,grade,questions,opens_at,duration_minutes}=req.body||{};
 if(!title || !Array.isArray(questions) || !questions.length) return res.status(400).json({error:'عنوان و دست‌کم یک سؤال لازم است'});
 for(const q of questions) if(!q.text || !Array.isArray(q.options) || q.options.length<2 || !Number.isInteger(q.answer) || q.answer<0 || q.answer>=q.options.length)
   return res.status(400).json({error:'ساختار یکی از سؤال‌ها معتبر نیست'});
 const r=db.prepare('INSERT INTO quizzes(title,grade,questions,opens_at,duration_minutes) VALUES(?,?,?,?,?)')
  .run(title,grade||'',JSON.stringify(questions),opens_at||'',Math.max(1,Number(duration_minutes)||30));
 res.json({id:r.lastInsertRowid,ok:true});
});
app.get('/api/quizzes',auth,(req,res)=>{
 const qs=db.prepare('SELECT id,title,grade,opens_at,duration_minutes FROM quizzes WHERE published=1 ORDER BY id DESC').all();
 res.json(qs);
});
app.get('/api/quizzes/:id',auth,(req,res)=>{
 const q=db.prepare('SELECT * FROM quizzes WHERE id=? AND published=1').get(req.params.id);
 if(!q) return res.status(404).json({error:'آزمون پیدا نشد'});
 const attempt=db.prepare('SELECT id,score FROM quiz_attempts WHERE quiz_id=? AND student_id=?').get(q.id,req.session.user.id);
 if(req.session.user.role==='student' && attempt) return res.status(409).json({error:'شما قبلاً در این آزمون شرکت کرده‌اید',score:attempt.score});
 res.json({...q,questions:JSON.parse(q.questions).map(({answer,...safe})=>safe)});
});
app.post('/api/quizzes/:id/submit',auth,(req,res)=>{
 if(req.session.user.role!=='student') return res.status(403).json({error:'فقط دانش‌آموز می‌تواند آزمون بدهد'});
 const q=db.prepare('SELECT * FROM quizzes WHERE id=? AND published=1').get(req.params.id);
 if(!q) return res.status(404).json({error:'آزمون پیدا نشد'});
 const existing=db.prepare('SELECT id FROM quiz_attempts WHERE quiz_id=? AND student_id=?').get(q.id,req.session.user.id);
 if(existing) return res.status(409).json({error:'آزمون قبلاً ارسال شده است'});
 const questions=JSON.parse(q.questions), answers=Array.isArray(req.body.answers)?req.body.answers:[];
 let correct=0;
 questions.forEach((item,i)=>{if(Number(answers[i])===Number(item.answer)) correct++;});
 const score=Math.round((correct/questions.length)*20*100)/100;
 db.prepare('INSERT INTO quiz_attempts(quiz_id,student_id,answers,score) VALUES(?,?,?,?)')
  .run(q.id,req.session.user.id,JSON.stringify(answers),score);
 res.json({ok:true,score});
});
app.get('/api/quiz-results',teacher,(req,res)=>{
 res.json(db.prepare(`SELECT t.id,t.score,t.submitted_at,u.name student_name,u.national_id,q.title quiz_title
 FROM quiz_attempts t JOIN users u ON u.id=t.student_id JOIN quizzes q ON q.id=t.quiz_id ORDER BY t.submitted_at DESC`).all());
});

app.get('/api/export/students.csv',teacher,(req,res)=>{
 const rows=db.prepare("SELECT national_id,name,grade,class_name FROM users WHERE role='student' ORDER BY grade,class_name,name").all();
 const csv=['کدملی,نام,پایه,کلاس',...rows.map(r=>[r.national_id,r.name,r.grade,r.class_name].map(v=>'"'+String(v||'').replace(/"/g,'""')+'"').join(','))].join('\n');
 res.setHeader('Content-Type','text/csv; charset=utf-8');
 res.setHeader('Content-Disposition','attachment; filename=students.csv');
 res.send('\uFEFF'+csv);
});
app.listen(PORT,()=>console.log(`Classroom manager running on http://localhost:${PORT}`));
